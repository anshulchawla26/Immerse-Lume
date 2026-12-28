import express, { Request, Response, NextFunction } from 'express';
import crypto from 'crypto';
import dns from 'dns';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import { createClient } from '@supabase/supabase-js';

try {
  dns.setDefaultResultOrder('ipv4first');
} catch {}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const JWT_SECRET = process.env.JWT_SECRET?.trim() || crypto.randomBytes(32).toString('hex');

function normalizeSupabaseUrl(raw?: string): string | undefined {
  if (!raw) return undefined;
  const cleaned = raw.trim().replace(/^['"]+|['"]+$/g, '');
  if (!cleaned || /^(MY_SUPABASE_URL|your-project\.supabase\.co|placeholder)$/i.test(cleaned)) {
    return undefined;
  }
  try {
    const parsed = new URL(cleaned);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return undefined;
    const cleanedPath = parsed.pathname
      .replace(/\/+$/, '')
      .replace(/\/(rest|auth|storage|realtime|graphql|functions)\/v1$/i, '');
    return parsed.origin + cleanedPath;
  } catch {
    return undefined;
  }
}

function normalizeSecretEnv(raw?: string): string | undefined {
  if (!raw) return undefined;
  const cleaned = raw.trim().replace(/^['"]+|['"]+$/g, '');
  if (!cleaned || /^(MY_SUPABASE_KEY|MY_SUPABASE_SERVICE_ROLE_KEY|placeholder)$/i.test(cleaned)) {
    return undefined;
  }
  return cleaned;
}

function createTimedSupabaseFetch(timeoutMs = 3500): typeof fetch {
  return (input: RequestInfo | URL, init?: RequestInit) => {
    const timeoutSignal = AbortSignal.timeout(timeoutMs);
    const signal = init?.signal && typeof (AbortSignal as any).any === 'function'
      ? (AbortSignal as any).any([init.signal, timeoutSignal])
      : init?.signal || timeoutSignal;

    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeoutPromise = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        reject(new Error(`Supabase request TimeoutError after ${timeoutMs}ms`));
      }, timeoutMs + 250);
    });

    return Promise.race([
      fetch(input, { ...init, signal }),
      timeoutPromise
    ]).finally(() => {
      if (timer) clearTimeout(timer);
    });
  };
}

let supaPublicReadBackoffUntil = 0;
let loggedSupaPublicFallback = false;

function isNetworkErrorMessage(msg?: string): boolean {
  if (!msg) return false;
  return /fetch failed|ENOTFOUND|ECONNREFUSED|ETIMEDOUT|EAI_AGAIN|TimeoutError|abort/i.test(msg);
}

function noteSupabasePublicReadIssue(reason?: string) {
  supaPublicReadBackoffUntil = Date.now() + 30_000;
  if (!loggedSupaPublicFallback) {
    loggedSupaPublicFallback = true;
    console.info(`[Catalog] Supabase currently unreachable (${reason || 'network unavailable'}); serving built-in catalog for public reads.`);
  }
}

function getSupabaseForPublicRead(includeUnpublished: boolean) {
  if (!includeUnpublished && Date.now() < supaPublicReadBackoffUntil) {
    return null;
  }
  return getSupabase();
}

function isSafePublicAnonKey(candidate?: string, serviceRoleKey?: string): boolean {
  if (!candidate) return false;
  if (serviceRoleKey && candidate === serviceRoleKey) return false;
  if (candidate.startsWith('sb_secret_')) return false;
  if (candidate.startsWith('sb_publishable_')) return true;

  const parts = candidate.split('.');
  if (parts.length === 3) {
    try {
      const payloadJson = Buffer.from(parts[1], 'base64url').toString('utf8');
      const payload = JSON.parse(payloadJson);
      return Boolean(payload && typeof payload === 'object' && payload.role === 'anon');
    } catch {
      return false;
    }
  }
  return false;
}

type PublicConfigIssue =
  | 'missing_supabase_url'
  | 'invalid_supabase_url'
  | 'missing_api_key'
  | 'server_config_exception'
  | null;

function getSafePublicSupabaseConfig() {
  const rawUrl = process.env.SUPABASE_URL || process.env.VITE_SUPABASE_URL;
  const supabaseUrl = normalizeSupabaseUrl(rawUrl);
  const serviceRoleKey = normalizeSecretEnv(process.env.SUPABASE_SERVICE_ROLE_KEY);
  const fallbackKey = normalizeSecretEnv(process.env.SUPABASE_KEY);
  const candidates = [
    normalizeSecretEnv(process.env.SUPABASE_ANON_KEY),
    normalizeSecretEnv(process.env.VITE_SUPABASE_ANON_KEY),
    fallbackKey
  ];
  const safeAnonKey = candidates.find((k) => isSafePublicAnonKey(k, serviceRoleKey)) || null;
  const hasServerServiceKey = Boolean(
    serviceRoleKey || (fallbackKey && !isSafePublicAnonKey(fallbackKey, serviceRoleKey))
  );
  const serverConfigured = isSupabaseConfigured();
  const configured = Boolean(supabaseUrl && (safeAnonKey || hasServerServiceKey || serverConfigured));

  let configIssue: PublicConfigIssue = null;
  if (!rawUrl || !rawUrl.trim()) {
    configIssue = 'missing_supabase_url';
  } else if (!supabaseUrl) {
    configIssue = 'invalid_supabase_url';
  } else if (!safeAnonKey && !hasServerServiceKey && !serverConfigured) {
    configIssue = 'missing_api_key';
  }

  let urlWasNormalized = false;
  if (rawUrl && supabaseUrl) {
    try {
      const parsedRaw = new URL(rawUrl.trim().replace(/^['"]+|['"]+$/g, ''));
      const rawOriginAndPath = parsedRaw.origin + parsedRaw.pathname.replace(/\/+$/, '');
      urlWasNormalized = rawOriginAndPath !== supabaseUrl;
    } catch {
      urlWasNormalized = false;
    }
  }

  return {
    configured,
    supabaseUrl: configured && supabaseUrl ? supabaseUrl : null,
    supabaseAnonKey: configured && supabaseUrl ? safeAnonKey : null,
    useServerRecovery: Boolean(configured && supabaseUrl && !safeAnonKey),
    urlWasNormalized,
    configIssue
  };
}

function maskEmailAddress(email?: string | null): string | undefined {
  if (!email || !email.includes('@')) return undefined;
  const [local, domain] = email.split('@');
  if (!local || !domain) return undefined;
  const visible = local.length <= 2 ? local[0] : local.slice(0, 2);
  return `${visible}***@${domain}`;
}

function validateRecoveryPassword(password: unknown): string | null {
  if (typeof password !== 'string' || password.length === 0) {
    return 'A new password is required.';
  }
  if (password.length < 8) {
    return 'Password must be at least 8 characters long.';
  }
  if (password.length > 128) {
    return 'Password must be 128 characters or fewer.';
  }
  if (!/[A-Z]/.test(password)) {
    return 'Password must include at least one uppercase letter.';
  }
  if (!/[a-z]/.test(password)) {
    return 'Password must include at least one lowercase letter.';
  }
  if (!/[0-9]/.test(password)) {
    return 'Password must include at least one number.';
  }
  return null;
}

function isPlainPasswordSessionToken(token: string): boolean {
  try {
    const decoded = jwt.decode(token);
    if (!decoded || typeof decoded !== 'object') return false;
    const amr = (decoded as any).amr;
    if (!Array.isArray(amr) || amr.length === 0) return false;
    const methods = amr
      .map((entry: any) => (typeof entry === 'string' ? entry : entry?.method))
      .filter((m: any): m is string => typeof m === 'string')
      .map((m: string) => m.toLowerCase());
    if (methods.includes('recovery') || methods.includes('otp') || methods.includes('magiclink')) {
      return false;
    }
    return methods.includes('password');
  } catch {
    return false;
  }
}

function mapServerRecoveryError(
  rawMessage?: string,
  errorCode?: string,
  stage = 'server_recovery'
): { status: number; message: string; diagnosticCode: string } {
  const code = String(errorCode || '').toLowerCase();
  const lower = `${code} ${String(rawMessage || '')}`.toLowerCase();
  const safeCode = (code || 'unknown').replace(/[^a-z0-9_:-]/g, '').slice(0, 48) || 'unknown';

  if (isNetworkErrorMessage(rawMessage)) {
    return {
      status: 503,
      message: 'Unable to reach Supabase authentication service. Please check your connection and try again.',
      diagnosticCode: `${stage}:network`
    };
  }
  if (
    lower.includes('invalid api key') ||
    lower.includes('no api key') ||
    lower.includes('no suitable key or wrong key type') ||
    lower.includes('invalid path specified') ||
    lower.includes('pgrst301') ||
    lower.includes('pgrst205')
  ) {
    return {
      status: 502,
      message: 'Supabase authentication configuration could not verify this request. Check SUPABASE_URL and API keys on the server.',
      diagnosticCode: `${stage}:config_${safeCode}`
    };
  }
  if (lower.includes('same_password') || lower.includes('different from the old password')) {
    return {
      status: 400,
      message: 'Your new password must be different from your current password.',
      diagnosticCode: `${stage}:same_password`
    };
  }
  if (lower.includes('weak_password') || lower.includes('password should be')) {
    return {
      status: 400,
      message: 'Please choose a stronger password that meets all security requirements.',
      diagnosticCode: `${stage}:weak_password`
    };
  }
  if (
    lower.includes('otp_expired') ||
    lower.includes('expired') ||
    lower.includes('flow_state_expired')
  ) {
    return {
      status: 401,
      message: 'This password recovery link has expired or has already been used. Please request a new recovery link.',
      diagnosticCode: `${stage}:${safeCode === 'unknown' ? 'expired' : safeCode}`
    };
  }
  if (
    lower.includes('session_not_found') ||
    lower.includes('session from session_id') ||
    lower.includes('refresh_token_not_found') ||
    lower.includes('refresh token is not valid') ||
    lower.includes('already used') ||
    lower.includes('revoked')
  ) {
    return {
      status: 401,
      message: 'This password recovery link has already been used or is no longer valid. Please request a new recovery link.',
      diagnosticCode: `${stage}:${safeCode === 'unknown' ? 'session_invalid' : safeCode}`
    };
  }
  return {
    status: 401,
    message: 'This password recovery link is invalid or has expired. Please request a new recovery link.',
    diagnosticCode: `${stage}:${safeCode}`
  };
}

export function isProductionEnv(): boolean {
  return Boolean(process.env.VERCEL || process.env.NODE_ENV === 'production');
}

export function isSupabaseConfigured(): boolean {
  const url = normalizeSupabaseUrl(process.env.SUPABASE_URL);
  const key = normalizeSecretEnv(process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_KEY);
  return Boolean(url && key);
}

// Supabase Server-Side Client Factory (Service Role Key is NEVER exposed to the frontend)
export function getSupabase() {
  const supabaseUrl = normalizeSupabaseUrl(process.env.SUPABASE_URL);
  const supabaseServiceKey = normalizeSecretEnv(process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_KEY);

  if (supabaseUrl && supabaseServiceKey) {
    return createClient(supabaseUrl, supabaseServiceKey, {
      auth: {
        autoRefreshToken: false,
        persistSession: false
      },
      global: {
        fetch: createTimedSupabaseFetch(4000)
      }
    });
  }
  return null;
}

// Isolated ephemeral auth client for password verification (never mutates main service_role client)
function createEphemeralAuthClient() {
  const supabaseUrl = normalizeSupabaseUrl(process.env.SUPABASE_URL);
  const supabaseKey = normalizeSecretEnv(process.env.SUPABASE_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY);

  if (supabaseUrl && supabaseKey) {
    return createClient(supabaseUrl, supabaseKey, {
      auth: {
        autoRefreshToken: false,
        persistSession: false
      },
      global: {
        fetch: createTimedSupabaseFetch(5000)
      }
    });
  }
  return null;
}

export const supabase = getSupabase();

// Paths for persistent data and uploads
// On Vercel serverless, root directory is read-only, so fallback to /tmp if write fails or in VERCEL env
const isVercel = !!process.env.VERCEL;
const LOCAL_DATA_DIR = path.resolve(__dirname, '../data');
const TMP_DATA_DIR = '/tmp';
const DATA_DIR = isVercel ? TMP_DATA_DIR : LOCAL_DATA_DIR;
const DB_FILE = path.resolve(DATA_DIR, 'database.json');
const UPLOADS_DIR = isVercel ? path.resolve('/tmp/uploads') : path.resolve(__dirname, '../public/uploads');

// Ensure directories exist safely
try {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
} catch (e) {
  console.warn('Could not create DATA_DIR, using fallback memory/tmp', e);
}

try {
  if (!fs.existsSync(UPLOADS_DIR)) {
    fs.mkdirSync(UPLOADS_DIR, { recursive: true });
  }
} catch (e) {
  console.warn('Could not create UPLOADS_DIR', e);
}

// Initial seed data (NO hardcoded administrator credentials)
export const initialData = {
  adminUser: null as {
    id: string;
    username: string;
    email: string;
    passwordHash: string;
    role: 'super_admin' | 'editor';
    isActive: boolean;
    tokenVersion: number;
  } | null,
  products: [
    {
      id: 'prod_1',
      slug: 'atelier-jar-screw-jar',
      name: 'Atelier Jar — Screw Jar',
      category: 'Glass Candles',
      subCategory: 'Classic Glass Vessels',
      shortDescription: 'Hand-poured natural soy wax housed in a luxurious glass jar with an elegant screw lid.',
      fullDescription: 'The Atelier Jar is the quintessential expression of Immerse Lume craftsmanship. Poured by hand with pure soy wax and blended with botanical fragrance oils, this 210g candle provides an even, clean burn for up to 40 hours. The tactile screw lid preserves fragrance intensity between uses and doubles as a heat-resistant pedestal.',
      images: [
        '/assets/images/product_atelier_screw_jar_1793372739090.jpg',
        '/assets/images/hero_luxury_candle_interior_1793372721571.jpg'
      ],
      fragrances: ['Crimson Canopy', 'Petals in the Hearth', 'White Garland', 'Orchid Pod'],
      colours: ['Red', 'Green', 'Light Blue', 'Pink', 'Purple', 'Yellow Orange'],
      weight: '210 g',
      vessel: 'Glass jar with screw lid',
      wicks: 1,
      burnTime: 'Approximately 40 hours',
      usage: 'Indoor use',
      countryOfOrigin: 'India',
      waxType: 'Natural soy wax',
      dimensions: 'Standard Atelier format',
      careInstructions: [
        'Trim cotton wick to 5mm before every lighting.',
        'Allow the wax pool to reach the glass edge on the first burn (approx 2-3 hours).',
        'Do not burn continuously for longer than 4 hours.',
        'Place on a stable, heat-resistant surface away from drafts.'
      ],
      featured: true,
      published: true,
      order: 1
    },
    {
      id: 'prod_2',
      slug: 'cascade-jar-line-jar',
      name: 'Cascade Jar — Line Jar',
      category: 'Glass Candles',
      subCategory: 'Fluted Glass Vessels',
      shortDescription: 'Refined vertical linear fluted glass casting delicate shadow plays as it burns.',
      fullDescription: 'The Cascade Jar captures architectural modernism through elegant vertical ribbing. When lit, the luminous flame projects soothing linear patterns across interior surfaces. Blended with artisanal botanicals and natural soy wax for 30 hours of continuous sensory elevation.',
      images: [
        '/assets/images/product_cascade_line_jar_1793372741134.jpg',
        '/assets/images/hero_luxury_candle_interior_1793372721571.jpg'
      ],
      fragrances: ['Crimson Canopy', 'Petals in the Hearth', 'White Garland'],
      colours: ['Red', 'Green', 'Dark Blue'],
      weight: '150 g',
      vessel: 'Glass jar with lines',
      wicks: 1,
      burnTime: 'Approximately 30 hours',
      usage: 'Indoor use',
      countryOfOrigin: 'India',
      waxType: 'Natural soy wax',
      dimensions: 'Standard Cascade format',
      careInstructions: [
        'Trim wick to 5mm before each use.',
        'Burn on heat-safe surfaces.',
        'Keep wax pool free of wick trimmings and foreign materials.'
      ],
      featured: true,
      published: true,
      order: 2
    },
    {
      id: 'prod_3',
      slug: 'stardust-jar-sparkle-jar',
      name: 'Stardust Jar — Sparkle Jar',
      category: 'Glass Candles',
      subCategory: 'Metallic & Shimmer Glass',
      shortDescription: 'Sparkle glass candle that shimmers with celestial luminescence when lit.',
      fullDescription: 'Designed for celebrations and enchanting evenings, the Stardust Jar features an ethereal sparkle glass finish. The candlelight gently reflects off microscopic golden and metallic pigments, creating a warm, ambient warmth that transforms any living space into a tranquil sanctuary.',
      images: [
        '/assets/images/product_stardust_sparkle_jar_1793372741046.jpg'
      ],
      fragrances: ['Crimson Canopy', 'Petals in the Hearth', 'Orchid Pod'],
      colours: ['Sparkle Pink', 'Copper', 'Silver'],
      weight: '128 g',
      vessel: 'Sparkle glass jar',
      wicks: 1,
      burnTime: 'Approximately 25 hours',
      usage: 'Indoor use',
      countryOfOrigin: 'India',
      waxType: 'Natural soy wax',
      dimensions: 'Standard Stardust format',
      careInstructions: [
        'Allow wax to melt completely across top surface.',
        'Wipe the exterior gently with a dry microfibre cloth.',
        'Extinguish with a candle snuffer to prevent smoke.'
      ],
      featured: true,
      published: true,
      order: 3
    },
    {
      id: 'prod_4',
      slug: 'lustre-bowl-small-urli',
      name: 'Lustre Bowl — Small Urli',
      category: 'Metal Candles',
      subCategory: 'Artisanal Metal Urli',
      shortDescription: 'Traditional hammered metal urli re-imagined as an opulent artisanal scented candle.',
      fullDescription: 'Paying homage to timeless Indian metalworking traditions, the Lustre Bowl is handcrafted in lustrous polished metals. Filled with golden soy wax and steeped in pure fragrance extracts, this statement urli candle serves as an exquisite centrepiece for meaningful rituals and serene living spaces.',
      images: [
        '/assets/images/product_lustre_bowl_urli_1793372740834.jpg'
      ],
      fragrances: ['Crimson Canopy', 'Petals in the Hearth', 'White Garland'],
      colours: ['Golden', 'Silver'],
      weight: '90 g',
      vessel: 'Metal urli container',
      wicks: 1,
      burnTime: 'Approximately 18 hours',
      usage: 'Indoor use',
      countryOfOrigin: 'India',
      waxType: 'Natural soy wax',
      dimensions: 'Standard Urli format',
      careInstructions: [
        'Vessel becomes warm during use; handle with care.',
        'Place upon the included felt base or a coaster.',
        'Re-use the solid metal bowl after candle life.'
      ],
      featured: true,
      published: true,
      order: 4
    },
    {
      id: 'prod_5',
      slug: 'mandala-tin',
      name: 'Mandala Tin',
      category: 'Mandala Candles',
      subCategory: 'Embossed Metal Tins',
      shortDescription: 'Ornately embossed mandala tins with matching decorative lids in three intricate motifs.',
      fullDescription: 'The Mandala Tin is a celebration of sacred geometry and intricate Indian decorative artistry. Available in three captivating designs, each tin is sealed with an airtight lid, making it portable and travel-friendly while safeguarding the delicate natural essential oils inside.',
      images: [
        '/assets/images/product_mandala_tin_candle_1793372741180.jpg'
      ],
      fragrances: ['Crimson Canopy', 'Petals in the Hearth', 'White Garland', 'Orchid Pod'],
      colours: ['Red', 'Blue', 'Pink'],
      weight: '100 g',
      vessel: 'Mandala tin jar with lid',
      wicks: 1,
      burnTime: 'Approximately 18 hours',
      usage: 'Indoor use',
      countryOfOrigin: 'India',
      waxType: 'Natural soy wax',
      dimensions: 'Standard Mandala format',
      careInstructions: [
        'Secure lid when not in use to preserve fragrance freshness.',
        'Never burn unattended.',
        'Repurpose tin as a jewellery or trinket keepsake.'
      ],
      featured: true,
      published: true,
      order: 5
    },
    {
      id: 'prod_6',
      slug: 'aroma-reed-diffuser',
      name: 'Aroma Reed Diffuser',
      category: 'Diffusers',
      subCategory: 'Continuous Room Diffusion',
      shortDescription: 'Apothecary amber bottle with natural rattan reeds delivering effortless, continuous scent.',
      fullDescription: 'For spaces that deserve an understated, constant fragrance presence without an open flame. Formulated with an alcohol-free, slow-evaporating diffuser base and saturated with our signature concentrated oils. Includes 8 porous rattan reeds.',
      images: [
        '/assets/images/collection_reed_diffusers_1793372755402.jpg'
      ],
      fragrances: ['Crimson Canopy', 'White Garland', 'Orchid Pod'],
      colours: ['Amber Glass', 'Frosted White'],
      weight: '150 ml',
      vessel: 'Apothecary glass bottle with natural reeds',
      wicks: 0,
      burnTime: 'Diffusion lasts 8-12 weeks',
      usage: 'Indoor use',
      countryOfOrigin: 'India',
      waxType: 'Alcohol-free botanical oil blend',
      dimensions: 'Standard Diffuser bottle',
      careInstructions: [
        'Flip reeds once a week for renewed fragrance vibrancy.',
        'Place in high-airflow areas for broad scent throw.'
      ],
      featured: true,
      published: true,
      order: 6
    },
    {
      id: 'prod_7',
      slug: 'pure-fragrance-dropper-oil',
      name: 'Pure Fragrance Dropper Oil',
      category: 'Diffuser Oils',
      subCategory: 'Concentrated Essence',
      shortDescription: 'Pure botanical fragrance concentrate with precision glass dropper for ultrasonic diffusers.',
      fullDescription: 'Our purest distillation of signature Immerse Lume accords. A few drops into an ultrasonic mist diffuser or oil burner immediately infuses large living areas with soothing, transportive aroma.',
      images: [
        '/assets/images/collection_reed_diffusers_1793372755402.jpg'
      ],
      fragrances: ['Crimson Canopy', 'Petals in the Hearth', 'White Garland', 'Orchid Pod'],
      colours: ['Amber Bottle with Glass Dropper'],
      weight: '30 ml',
      vessel: 'Amber dropper bottle',
      wicks: 0,
      burnTime: 'Over 200 drops',
      usage: 'Indoor use',
      countryOfOrigin: 'India',
      waxType: 'Pure essential oil concentrate',
      dimensions: '30 ml dropper',
      careInstructions: [
        'Add 5-8 drops to water in ultrasonic diffusers.',
        'Store in a cool place away from direct sunlight.'
      ],
      featured: false,
      published: true,
      order: 7
    },
    {
      id: 'prod_8',
      slug: 'bespoke-signature-gift-box',
      name: 'Bespoke Signature Gift Box',
      category: 'Gift Sets',
      subCategory: 'Luxury Gift Packaging',
      shortDescription: 'Couture ivory presentation box adorned with gold foil embossing and raw silk ribbons.',
      fullDescription: 'Crafted for weddings, corporate gifting, and intimate milestone celebrations. The Bespoke Signature Gift Box presents a curated duet or quartet of Immerse Lume candles and diffusers, enveloped in weighted tissue and sealed with our insignia wax seal.',
      images: [
        '/assets/images/collection_gift_sets_1793372756741.jpg'
      ],
      fragrances: ['Crimson Canopy & White Garland Duet', 'Complete Quartet Collection'],
      colours: ['Champagne Ivory & Gold'],
      weight: 'Curated Ensemble',
      vessel: 'Rigid gold-embossed presentation box',
      wicks: 2,
      burnTime: 'Varies by curated items',
      usage: 'Indoor use',
      countryOfOrigin: 'India',
      waxType: 'Natural soy wax & pure oils',
      dimensions: 'Custom gifting box',
      careInstructions: [
        'Includes dedicated candle care handbook and bespoke gift card.'
      ],
      featured: true,
      published: true,
      order: 8
    }
  ],
  collections: [
    {
      id: 'col_1',
      slug: 'glass-candles',
      name: 'Glass Candles',
      parentCategory: 'Candles',
      description: 'Luminous mouth-blown and textured glass vessels with screw lids and delicate fluted linear details.',
      image: '/assets/images/product_atelier_screw_jar_1793372739090.jpg',
      order: 1,
      published: true
    },
    {
      id: 'col_2',
      slug: 'metal-candles',
      name: 'Metal Candles',
      parentCategory: 'Candles',
      description: 'Handcrafted metallic urlis in polished gold and silver, celebrating timeless heritage metalwork.',
      image: '/assets/images/product_lustre_bowl_urli_1793372740834.jpg',
      order: 2,
      published: true
    },
    {
      id: 'col_3',
      slug: 'mandala-candles',
      name: 'Mandala Candles',
      parentCategory: 'Candles',
      description: 'Intricately embossed travel tins showcasing sacred mandala motifs and vibrant jewel hues.',
      image: '/assets/images/product_mandala_tin_candle_1793372741180.jpg',
      order: 3,
      published: true
    },
    {
      id: 'col_4',
      slug: 'diffusers',
      name: 'Diffusers',
      parentCategory: 'Diffusers',
      description: 'Slow-releasing room diffusers with natural porous reeds for flame-free continuous ambiance.',
      image: '/assets/images/collection_reed_diffusers_1793372755402.jpg',
      order: 4,
      published: true
    },
    {
      id: 'col_5',
      slug: 'diffuser-oils',
      name: 'Diffuser Oils',
      parentCategory: 'Diffuser Oils',
      description: 'Pure concentrated fragrance distillations formulated for oil burners and ultrasonic nebulisers.',
      image: '/assets/images/collection_reed_diffusers_1793372755402.jpg',
      order: 5,
      published: true
    },
    {
      id: 'col_6',
      slug: 'gift-sets',
      name: 'Gift Sets',
      parentCategory: 'Gift Sets',
      description: 'Exquisite gifting presentations with gold foil embossing, bespoke ribbons, and curated fragrance pairings.',
      image: '/assets/images/collection_gift_sets_1793372756741.jpg',
      order: 6,
      published: true
    }
  ],
  fragrances: [
    {
      id: 'frag_1',
      slug: 'crimson-canopy',
      name: 'Crimson Canopy',
      subTitle: 'Saffron Sandal',
      tagline: 'The warmth of spice. The richness of wood.',
      description: 'A luxurious fragrance that captures the golden intensity of saffron resting over creamy sandalwood. Soft floral nuances add refinement, while amber and musk create a warm, lingering finish.',
      image: '/assets/images/fragrance_crimson_canopy_1793372721733.jpg',
      notes: {
        top: 'Saffron, Cardamom',
        heart: 'Sandalwood, Soft Rose',
        base: 'Amber, Musk'
      },
      published: true
    },
    {
      id: 'frag_2',
      slug: 'petals-in-the-hearth',
      name: 'Petals in the Hearth',
      subTitle: 'Rose & Oudh',
      tagline: 'Where delicate florals meet smoky warmth.',
      description: 'Inspired by crimson rose petals resting beside a glowing fireplace, this evocative fragrance brings together the romantic softness of rose and the deep, resinous character of oudh.',
      image: '/assets/images/fragrance_rose_oudh_1793372722523.jpg',
      notes: {
        floral: 'Romantic Rose',
        woody: 'Rich Oudh',
        overall: 'Warm, deep and sophisticated'
      },
      published: true
    },
    {
      id: 'frag_3',
      slug: 'white-garland',
      name: 'White Garland',
      subTitle: 'Arabian Jasmine',
      tagline: 'A garland of flowers, captured in fragrance.',
      description: 'Inspired by traditional mogra garlands and the beauty of floral adornment, White Garland celebrates the luminous elegance of Arabian jasmine sambac. Dewy green notes and sheer neroli lend a fresh, delicate quality.',
      image: '/assets/images/fragrance_white_garland_1793372723195.jpg',
      notes: {
        top: 'Dewy Greens',
        heart: 'Arabian Jasmine Sambac',
        base: 'Sheer Neroli'
      },
      published: true
    },
    {
      id: 'frag_4',
      slug: 'orchid-pod',
      name: 'Orchid Pod',
      subTitle: 'Warm Vanilla',
      tagline: 'The irresistible warmth of golden vanilla.',
      description: 'An indulgent fragrance built around sun-cured vanilla, golden tonka and dark amber. Smooth and enveloping, it creates a comforting sense of warmth.',
      image: '/assets/images/fragrance_orchid_vanilla_1793372723557.jpg',
      notes: {
        top: 'Sun-Cured Vanilla',
        heart: 'Golden Tonka',
        base: 'Dark Amber'
      },
      published: true
    }
  ],
  sections: [
    {
      id: 'sec_hero',
      page: 'home',
      sectionKey: 'hero',
      title: 'The Art of Living in the Moment',
      subTitle: 'Immerse Lume Luxury Fragrance',
      content: 'Discover the art of fragrance, thoughtfully crafted to transform everyday spaces into extraordinary experiences.',
      mediaUrl: '/assets/images/hero_luxury_candle_interior_1793372721571.jpg',
      mediaType: 'image',
      buttonText: 'Explore Collections',
      buttonLink: '/collections',
      secondaryButtonText: 'Discover Our Story',
      secondaryButtonLink: '/story',
      layout: 'full',
      visible: true,
      order: 1
    },
    {
      id: 'sec_philosophy',
      page: 'home',
      sectionKey: 'philosophy',
      title: 'Our Philosophy',
      subTitle: 'Elevate Every Moment',
      content: 'At Immerse Lume, we believe that fragrance has the power to transform a space, evoke emotions and turn everyday rituals into cherished experiences. Inspired by the beauty of nature, the warmth of meaningful moments and the timeless appeal of elegant design, we create scented candles that bring together captivating fragrances and beautiful glass vessels.',
      secondaryContent: 'Our philosophy is simple: create fragrances that inspire you to pause, breathe and immerse yourself in the present.',
      mediaUrl: '/assets/images/product_atelier_screw_jar_1793372739090.jpg',
      mediaType: 'image',
      buttonText: 'Read Our Story',
      buttonLink: '/story',
      layout: 'split-right',
      visible: true,
      order: 2
    },
    {
      id: 'sec_lifestyle',
      page: 'home',
      sectionKey: 'lifestyle',
      title: 'Create Moments Worth Remembering',
      subTitle: 'Lifestyle Editorial',
      content: 'Whether welcoming guests into your home, winding down at twilight, or gifting someone an unforgettable gesture of affection, Immerse Lume creates an atmospheric sanctuary of warmth and tranquility.',
      mediaUrl: '/assets/images/hero_luxury_candle_interior_1793372721571.jpg',
      mediaType: 'image',
      buttonText: 'Explore Fragrance Notes',
      buttonLink: '/fragrances',
      layout: 'split-left',
      visible: true,
      order: 3
    },
    {
      id: 'sec_statement',
      page: 'home',
      sectionKey: 'statement',
      title: 'Immerse Yourself in the Extraordinary.',
      subTitle: 'Immerse Lume',
      content: 'Handcrafted natural soy wax candles and botanical diffusers created with quiet sophistication and artistic purpose.',
      buttonText: 'Contact for Enquiries',
      buttonLink: '/contact',
      layout: 'centered',
      visible: true,
      order: 4
    }
  ],
  globalSettings: {
    siteName: 'Immerse Lume',
    tagline: 'Elevate Every Moment.',
    announcementBar: {
      text: 'Complimentary bespoke gift presentation on all celebratory orders · Handcrafted in India',
      visible: true,
      link: '/gifting'
    },
    logoText: 'IMMERSE LUME',
    logoImage: '',
    contactEmail: 'concierge@immerselume.com',
    contactPhone: '+91 98200 12345',
    contactAddress: 'Studio Immerse Lume, Mumbai & New Delhi, India',
    instagramUrl: 'https://instagram.com/immerselume',
    footerCopyright: '© 2026 Immerse Lume. All rights reserved.',
    footerDescription: 'Luxury home fragrance house creating scented candles, diffusers, and sensory vessels inspired by the art of living in the moment.',
    seo: {
      metaTitle: 'Immerse Lume | Luxury Home Fragrance — Elevate Every Moment',
      metaDescription: 'Discover luxury scented candles, glass vessels, reed diffusers, and signature fragrances crafted from natural soy wax.',
      keywords: 'luxury candles, home fragrance, soy wax candles, reed diffusers, artisan glass vessels, Immerse Lume',
      ogImage: '/assets/images/hero_luxury_candle_interior_1793372721571.jpg'
    }
  },
  designSettings: {
    primaryColor: '#1C1B1A',
    accentColor: '#C29B38',
    bgColor: '#FDFBF7',
    headingFont: 'Cormorant Garamond',
    bodyFont: 'Plus Jakarta Sans',
    borderRadius: '4px'
  },
  mediaItems: [
    {
      id: 'med_1',
      name: 'hero_luxury_candle_interior.jpg',
      url: '/assets/images/hero_luxury_candle_interior_1793372721571.jpg',
      type: 'image',
      folder: 'Editorial',
      size: '1.2 MB',
      createdAt: new Date().toISOString()
    },
    {
      id: 'med_2',
      name: 'fragrance_crimson_canopy.jpg',
      url: '/assets/images/fragrance_crimson_canopy_1793372721733.jpg',
      type: 'image',
      folder: 'Fragrances',
      size: '890 KB',
      createdAt: new Date().toISOString()
    },
    {
      id: 'med_3',
      name: 'fragrance_rose_oudh.jpg',
      url: '/assets/images/fragrance_rose_oudh_1793372722523.jpg',
      type: 'image',
      folder: 'Fragrances',
      size: '920 KB',
      createdAt: new Date().toISOString()
    },
    {
      id: 'med_4',
      name: 'fragrance_white_garland.jpg',
      url: '/assets/images/fragrance_white_garland_1793372723195.jpg',
      type: 'image',
      folder: 'Fragrances',
      size: '840 KB',
      createdAt: new Date().toISOString()
    },
    {
      id: 'med_5',
      name: 'fragrance_orchid_vanilla.jpg',
      url: '/assets/images/fragrance_orchid_vanilla_1793372723557.jpg',
      type: 'image',
      folder: 'Fragrances',
      size: '980 KB',
      createdAt: new Date().toISOString()
    },
    {
      id: 'med_6',
      name: 'product_atelier_screw_jar.jpg',
      url: '/assets/images/product_atelier_screw_jar_1793372739090.jpg',
      type: 'image',
      folder: 'Products',
      size: '760 KB',
      createdAt: new Date().toISOString()
    },
    {
      id: 'med_7',
      name: 'product_cascade_line_jar.jpg',
      url: '/assets/images/product_cascade_line_jar_1793372741134.jpg',
      type: 'image',
      folder: 'Products',
      size: '810 KB',
      createdAt: new Date().toISOString()
    },
    {
      id: 'med_8',
      name: 'product_stardust_sparkle_jar.jpg',
      url: '/assets/images/product_stardust_sparkle_jar_1793372741046.jpg',
      type: 'image',
      folder: 'Products',
      size: '890 KB',
      createdAt: new Date().toISOString()
    },
    {
      id: 'med_9',
      name: 'product_lustre_bowl_urli.jpg',
      url: '/assets/images/product_lustre_bowl_urli_1793372740834.jpg',
      type: 'image',
      folder: 'Products',
      size: '730 KB',
      createdAt: new Date().toISOString()
    },
    {
      id: 'med_10',
      name: 'product_mandala_tin_candle.jpg',
      url: '/assets/images/product_mandala_tin_candle_1793372741180.jpg',
      type: 'image',
      folder: 'Products',
      size: '850 KB',
      createdAt: new Date().toISOString()
    },
    {
      id: 'med_11',
      name: 'collection_reed_diffusers.jpg',
      url: '/assets/images/collection_reed_diffusers_1793372755402.jpg',
      type: 'image',
      folder: 'Collections',
      size: '900 KB',
      createdAt: new Date().toISOString()
    },
    {
      id: 'med_12',
      name: 'collection_gift_sets.jpg',
      url: '/assets/images/collection_gift_sets_1793372756741.jpg',
      type: 'image',
      folder: 'Gifting',
      size: '940 KB',
      createdAt: new Date().toISOString()
    }
  ],
  enquiries: [
    {
      id: 'enq_1',
      name: 'Aria Montgomery',
      email: 'aria.m@lifestyle-studio.com',
      phone: '+91 99887 65432',
      subject: 'Custom Corporate Gifting for Annual Gala',
      message: 'We are organizing an end-of-year executive retreat in Udaipur and would like to order 120 custom Bespoke Signature Gift Boxes featuring the Crimson Canopy and White Garland fragrances.',
      createdAt: new Date(Date.now() - 3600000 * 24).toISOString(),
      status: 'new'
    }
  ]
};

// Resilient database load with in-memory fallback
let inMemoryDb: any = null;

function loadDatabase() {
  if (inMemoryDb) return inMemoryDb;
  try {
    if (fs.existsSync(DB_FILE)) {
      const content = fs.readFileSync(DB_FILE, 'utf-8');
      const parsed = JSON.parse(content);
      inMemoryDb = { ...initialData, ...parsed };
      return inMemoryDb;
    }
  } catch (err) {
    console.warn('Could not read from DB_FILE, falling back to initial data', err);
  }

  inMemoryDb = { ...initialData };
  try {
    fs.writeFileSync(DB_FILE, JSON.stringify(initialData, null, 2), 'utf-8');
  } catch (err) {
    // Expected on read-only environments
  }
  return inMemoryDb;
}

function saveDatabase(data: any) {
  inMemoryDb = data;
  try {
    fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2), 'utf-8');
  } catch (err) {
    // If writing to DB_FILE fails, attempt /tmp fallback
    try {
      fs.writeFileSync('/tmp/database.json', JSON.stringify(data, null, 2), 'utf-8');
    } catch (e) {
      // Memory persistence retained
    }
  }
}

export const db = loadDatabase();

export const app = express();
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));

// Strict origin CORS & Cache-Control handling (No wildcard CORS on authenticated APIs)
app.use((req: Request, res: Response, next: NextFunction) => {
  const origin = req.headers.origin;
  const host = req.get('host');
  const allowedOrigins = new Set<string>();
  if (host) {
    allowedOrigins.add(`http://${host}`);
    allowedOrigins.add(`https://${host}`);
  }
  if (process.env.APP_URL) {
    try {
      allowedOrigins.add(new URL(process.env.APP_URL).origin);
    } catch {}
  }
  if (process.env.VERCEL_URL) {
    allowedOrigins.add(`https://${process.env.VERCEL_URL}`);
  }

  if (origin && allowedOrigins.has(origin)) {
    res.header('Access-Control-Allow-Origin', origin);
    res.header('Vary', 'Origin');
  }
  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, Authorization');

  if (req.path.startsWith('/api/')) {
    res.header('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
    res.header('Pragma', 'no-cache');
  }

  if (req.method === 'OPTIONS') {
    return res.sendStatus(204);
  }
  next();
});

// Static uploads & images serving
app.use('/uploads', express.static(UPLOADS_DIR));
app.use('/assets/images', express.static(path.resolve(__dirname, '../public/assets/images')));
app.use('/src/assets/images', express.static(path.resolve(__dirname, '../public/assets/images')));

// Server-side token & session revocation registries
const revokedTokens = new Set<string>();
const revokedSessionIds = new Set<string>();

function decodeJwtClaimsUnsafe(token: string): { iat?: number; session_id?: string; sub?: string } {
  try {
    const decoded = jwt.decode(token);
    if (decoded && typeof decoded === 'object') {
      return decoded as { iat?: number; session_id?: string; sub?: string };
    }
  } catch {}
  return {};
}

async function verifyTokenIdentity(token: string): Promise<
  | {
      ok: true;
      user: {
        id: string;
        username: string;
        email: string;
        role: 'super_admin' | 'editor';
        authProvider: 'supabase' | 'local';
        sessionId?: string;
        appMetadata?: Record<string, any>;
      };
    }
  | { ok: false; status: number; error: string }
> {
  if (!token || revokedTokens.has(token)) {
    return { ok: false, status: 401, error: 'Session has been revoked or expired' };
  }

  const supa = getSupabase();

  // Path A: Supabase is configured -> Verify EXCLUSIVELY against Supabase Auth + admin_users
  if (supa) {
    try {
      const { data: authData, error: authErr } = await supa.auth.getUser(token);
      if (authErr || !authData?.user) {
        if (isNetworkErrorMessage(authErr?.message)) {
          return { ok: false, status: 503, error: 'Authentication service temporarily unreachable' };
        }
        return { ok: false, status: 401, error: 'Invalid, expired, or revoked authentication token' };
      }

      const claims = decodeJwtClaimsUnsafe(token);
      const appMeta = authData.user.app_metadata || {};

      if (claims.session_id) {
        if (revokedSessionIds.has(claims.session_id)) {
          return { ok: false, status: 401, error: 'Session has been logged out' };
        }
        if (Array.isArray(appMeta.revoked_session_ids) && appMeta.revoked_session_ids.includes(claims.session_id)) {
          return { ok: false, status: 401, error: 'Session has been invalidated' };
        }
      }

      if (
        typeof appMeta.tokens_valid_after_sec === 'number' &&
        typeof claims.iat === 'number' &&
        claims.iat < appMeta.tokens_valid_after_sec
      ) {
        return { ok: false, status: 401, error: 'Session invalidated after credential change. Please sign in again.' };
      }

      const { data: adminRecord, error: supaErr } = await supa
        .from('admin_users')
        .select('id, email, role, is_active')
        .eq('id', authData.user.id)
        .maybeSingle();

      if (supaErr || !adminRecord) {
        return {
          ok: false,
          status: 403,
          error: 'Access denied: Account is not registered as an administrator.'
        };
      }

      if (!adminRecord.is_active) {
        return {
          ok: false,
          status: 403,
          error: 'Access revoked: Administrator account has been disabled.'
        };
      }

      if (adminRecord.role !== 'super_admin' && adminRecord.role !== 'editor') {
        return {
          ok: false,
          status: 403,
          error: 'Access denied: Invalid administrator role.'
        };
      }

      return {
        ok: true,
        user: {
          id: adminRecord.id,
          username: adminRecord.email.split('@')[0],
          email: adminRecord.email,
          role: adminRecord.role,
          authProvider: 'supabase',
          sessionId: claims.session_id,
          appMetadata: appMeta
        }
      };
    } catch {
      return { ok: false, status: 401, error: 'Invalid or expired session token' };
    }
  }

  // Path B: Supabase is NOT configured
  if (isProductionEnv()) {
    return {
      ok: false,
      status: 503,
      error: 'Authentication unavailable: Supabase configuration is required in production.'
    };
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET) as {
      id: string;
      role: 'super_admin' | 'editor';
      tv?: number;
      authProvider?: string;
    };

    if (decoded.authProvider !== 'local' || !db.adminUser) {
      return { ok: false, status: 403, error: 'Access denied: Invalid session authority.' };
    }

    if (decoded.id !== db.adminUser.id || db.adminUser.isActive === false) {
      return { ok: false, status: 403, error: 'Access revoked: Administrator account is disabled.' };
    }

    if (decoded.tv !== (db.adminUser.tokenVersion || 1)) {
      return { ok: false, status: 401, error: 'Session revoked after credential update or logout.' };
    }

    return {
      ok: true,
      user: {
        id: db.adminUser.id,
        username: db.adminUser.username,
        email: db.adminUser.email,
        role: db.adminUser.role,
        authProvider: 'local'
      }
    };
  } catch {
    return { ok: false, status: 401, error: 'Invalid or expired session token' };
  }
}

// Authentication Middleware
export async function authenticateAdmin(req: Request, res: Response, next: NextFunction) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Authorization token required' });
  }

  const token = authHeader.slice(7).trim();
  const verification = await verifyTokenIdentity(token);
  if (!verification.ok) {
    return res.status(verification.status).json({ error: verification.error });
  }

  (req as any).user = verification.user;
  (req as any).authToken = token;
  return next();
}

// Middleware: Enforce Super Admin Permissions
export function requireSuperAdmin(req: Request, res: Response, next: NextFunction) {
  const user = (req as any).user;
  if (!user || user.role !== 'super_admin') {
    return res.status(403).json({
      error: 'Permission denied: This operation requires Super Admin privileges.'
    });
  }
  next();
}

// ---------------- REST API ROUTES ----------------

// Setup Status & One-Time Local Setup (Strictly disabled when Supabase is configured or in production)
app.get('/api/auth/setup-status', (_req: Request, res: Response) => {
  const supaConfigured = isSupabaseConfigured();
  const prod = isProductionEnv();
  return res.json({
    supabaseConfigured: supaConfigured,
    needsSetup: !supaConfigured && !prod && !db.adminUser,
    productionBlocked: !supaConfigured && prod
  });
});

app.post('/api/auth/setup', (req: Request, res: Response) => {
  if (isSupabaseConfigured()) {
    return res.status(403).json({ error: 'Initial local setup is disabled when Supabase is configured.' });
  }
  if (isProductionEnv()) {
    return res.status(403).json({ error: 'Initial local setup is disabled in production.' });
  }
  if (db.adminUser) {
    return res.status(403).json({ error: 'Administrator account is already claimed.' });
  }

  const { email, username, password } = req.body || {};
  const cleanEmail = String(email || '').trim().toLowerCase();
  const cleanUsername = String(username || cleanEmail.split('@')[0] || '').trim();
  const cleanPassword = String(password || '').trim();

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
    return res.status(400).json({ error: 'A valid administrator email address is required.' });
  }
  if (cleanUsername.length < 3) {
    return res.status(400).json({ error: 'Username must be at least 3 characters long.' });
  }
  if (cleanPassword.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters long.' });
  }

  db.adminUser = {
    id: `admin_${crypto.randomUUID()}`,
    username: cleanUsername,
    email: cleanEmail,
    passwordHash: bcrypt.hashSync(cleanPassword, 12),
    role: 'super_admin',
    isActive: true,
    tokenVersion: 1
  };
  saveDatabase(db);

  const token = jwt.sign(
    {
      id: db.adminUser.id,
      role: db.adminUser.role,
      tv: db.adminUser.tokenVersion,
      authProvider: 'local'
    },
    JWT_SECRET,
    { expiresIn: '12h' }
  );

  return res.status(201).json({
    token,
    user: {
      id: db.adminUser.id,
      username: db.adminUser.username,
      email: db.adminUser.email,
      role: db.adminUser.role
    }
  });
});

// Auth endpoints
app.post('/api/auth/login', async (req: Request, res: Response) => {
  const { email, username, password } = req.body || {};
  const identifier = String(email || username || '').trim();
  if (!identifier || !password) {
    return res.status(400).json({ error: 'Email and password are required' });
  }

  const supa = getSupabase();

  // Path A: Supabase Authoritative Authentication ONLY (When Supabase is configured)
  if (supa) {
    try {
      const authClient = createEphemeralAuthClient();
      if (!authClient) {
        return res.status(500).json({ error: 'Authentication client initialization error' });
      }

      const { data: authData, error: authError } = await authClient.auth.signInWithPassword({
        email: identifier,
        password: String(password)
      });

      if (authError || !authData?.user || !authData?.session) {
        if (isNetworkErrorMessage(authError?.message)) {
          return res.status(503).json({
            error: 'Unable to reach Supabase authentication service. Check that SUPABASE_URL is active and reachable.'
          });
        }
        return res.status(401).json({ error: 'Invalid email or password' });
      }

      // Query admin_users table for authorization & active status
      const { data: adminRecord, error: adminErr } = await supa
        .from('admin_users')
        .select('id, email, role, is_active')
        .eq('id', authData.user.id)
        .maybeSingle();

      if (adminErr || !adminRecord) {
        await supa.auth.admin.signOut(authData.session.access_token, 'global').catch(() => {});
        return res.status(403).json({
          error: 'Access denied: Account authenticated in Supabase but not authorized in admin_users.'
        });
      }

      if (!adminRecord.is_active) {
        await supa.auth.admin.signOut(authData.session.access_token, 'global').catch(() => {});
        return res.status(403).json({
          error: 'Access denied: Administrator account has been deactivated.'
        });
      }

      // Return genuine Supabase Auth access token (never local JWT)
      return res.json({
        token: authData.session.access_token,
        user: {
          id: adminRecord.id,
          username: adminRecord.email.split('@')[0],
          email: adminRecord.email,
          role: adminRecord.role
        }
      });
    } catch {
      return res.status(500).json({ error: 'Authentication service error' });
    }
  }

  // Path B: Autonomous Non-Production Local Mode (STRICTLY disabled when Supabase is configured or in production)
  if (isProductionEnv()) {
    return res.status(503).json({
      error: 'Authentication unavailable: Supabase configuration is required in production.'
    });
  }

  const admin = db.adminUser;
  if (!admin) {
    return res.status(403).json({
      error: 'No administrator account configured. Complete initial setup first.',
      needsSetup: true
    });
  }

  if (admin.isActive === false) {
    return res.status(403).json({ error: 'Access denied: Administrator account has been deactivated.' });
  }

  const inputIdentifier = identifier.toLowerCase();
  const currentUsername = (admin.username || '').toLowerCase();
  const currentEmail = (admin.email || '').toLowerCase();

  if (inputIdentifier !== currentUsername && inputIdentifier !== currentEmail) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }

  const isMatch = bcrypt.compareSync(String(password), admin.passwordHash);
  if (!isMatch) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }

  const token = jwt.sign(
    {
      id: admin.id,
      role: admin.role,
      tv: admin.tokenVersion || 1,
      authProvider: 'local'
    },
    JWT_SECRET,
    { expiresIn: '12h' }
  );

  return res.json({
    token,
    user: {
      id: admin.id,
      username: admin.username,
      email: admin.email,
      role: admin.role
    }
  });
});

app.post('/api/auth/logout', authenticateAdmin, async (req: Request, res: Response) => {
  const user = (req as any).user;
  const token = (req as any).authToken as string;

  revokedTokens.add(token);
  if (user?.sessionId) {
    revokedSessionIds.add(user.sessionId);
  }

  const supa = getSupabase();
  if (supa && user.authProvider === 'supabase') {
    try {
      await supa.auth.admin.signOut(token, 'local').catch(() => {});
      if (user.sessionId) {
        const existingRevoked: string[] = Array.isArray(user.appMetadata?.revoked_session_ids)
          ? user.appMetadata.revoked_session_ids
          : [];
        const updatedRevoked = [...new Set([...existingRevoked, user.sessionId])].slice(-20);
        await supa.auth.admin
          .updateUserById(user.id, {
            app_metadata: {
              ...(user.appMetadata || {}),
              revoked_session_ids: updatedRevoked
            }
          })
          .catch(() => {});
      }
    } catch {}
    return res.json({ success: true, message: 'Session terminated.' });
  }

  if (db.adminUser) {
    db.adminUser.tokenVersion = (db.adminUser.tokenVersion || 1) + 1;
    saveDatabase(db);
  }
  return res.json({ success: true, message: 'Session terminated.' });
});

app.get('/api/auth/me', authenticateAdmin, (req: Request, res: Response) => {
  const user = (req as any).user;
  return res.json({
    user: {
      id: user.id,
      username: user.username,
      email: user.email,
      role: user.role
    }
  });
});

async function handleChangeCredentials(req: Request, res: Response) {
  const { currentPassword, newUsername, newEmail, newPassword } = req.body || {};
  const user = (req as any).user;
  const currentToken = (req as any).authToken as string;

  if (!currentPassword) {
    return res.status(400).json({ error: 'Current password is required to update credentials' });
  }

  const supa = getSupabase();

  // Supabase Path (Exclusively used when Supabase is configured)
  if (supa) {
    try {
      const authClient = createEphemeralAuthClient();
      if (!authClient) {
        return res.status(500).json({ error: 'Authentication client unavailable' });
      }

      const { data: verifyData, error: verifyErr } = await authClient.auth.signInWithPassword({
        email: user.email,
        password: String(currentPassword)
      });

      if (verifyErr || !verifyData?.user) {
        return res.status(401).json({ error: 'Current password does not match' });
      }

      // Immediately terminate the temporary verification session
      if (verifyData.session?.access_token) {
        await supa.auth.admin.signOut(verifyData.session.access_token, 'local').catch(() => {});
      }

      const updatePayload: any = {};
      const cleanNewEmail = newEmail ? String(newEmail).trim().toLowerCase() : undefined;
      const cleanNewPassword = newPassword ? String(newPassword).trim() : undefined;

      if (cleanNewPassword) {
        if (cleanNewPassword.length < 8) {
          return res.status(400).json({ error: 'New password must be at least 8 characters long' });
        }
        updatePayload.password = cleanNewPassword;
      }

      if (cleanNewEmail && cleanNewEmail !== user.email.toLowerCase()) {
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanNewEmail)) {
          return res.status(400).json({ error: 'Please provide a valid email address' });
        }
        updatePayload.email = cleanNewEmail;
        updatePayload.email_confirm = true;
      }

      const validAfterSec = Math.floor(Date.now() / 1000) + 1;
      updatePayload.app_metadata = {
        ...(user.appMetadata || {}),
        tokens_valid_after_sec: validAfterSec,
        revoked_session_ids: user.sessionId
          ? [...new Set([...(user.appMetadata?.revoked_session_ids || []), user.sessionId])].slice(-20)
          : user.appMetadata?.revoked_session_ids || []
      };

      const { error: updateErr } = await supa.auth.admin.updateUserById(user.id, updatePayload);
      if (updateErr) {
        return res.status(400).json({ error: updateErr.message });
      }

      if (cleanNewEmail && cleanNewEmail !== user.email.toLowerCase()) {
        const { error: adminEmailErr } = await supa
          .from('admin_users')
          .update({ email: cleanNewEmail })
          .eq('id', user.id);
        if (adminEmailErr) {
          return res.status(400).json({ error: `Email updated in Auth but failed in admin_users: ${adminEmailErr.message}` });
        }
      }

      // Revoke ALL existing sessions globally in Supabase Auth & local registry
      revokedTokens.add(currentToken);
      if (user.sessionId) {
        revokedSessionIds.add(user.sessionId);
      }
      await supa.auth.admin.signOut(currentToken, 'global').catch(() => {});

      // Wait until validAfterSec boundary passes so immediate subsequent login receives fresh valid iat
      const msToWait = Math.max(0, validAfterSec * 1000 - Date.now());
      if (msToWait > 0) {
        await new Promise((resolve) => setTimeout(resolve, msToWait + 50));
      }

      return res.json({
        success: true,
        reauthRequired: true,
        message: 'Supabase administrator credentials updated and all existing sessions revoked. Please sign in with your new credentials.',
        user: {
          id: user.id,
          username: (cleanNewEmail || user.email).split('@')[0],
          email: cleanNewEmail || user.email,
          role: user.role
        }
      });
    } catch (err: any) {
      return res.status(500).json({ error: err.message || 'Failed to update credentials' });
    }
  }

  // Non-production Local Mode
  if (isProductionEnv() || !db.adminUser) {
    return res.status(403).json({ error: 'Local credential management unavailable.' });
  }

  const isMatch = bcrypt.compareSync(String(currentPassword), db.adminUser.passwordHash);
  if (!isMatch) {
    return res.status(401).json({ error: 'Current password does not match' });
  }

  if (newUsername && String(newUsername).trim().length >= 3) {
    db.adminUser.username = String(newUsername).trim();
  }
  if (newEmail && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(newEmail).trim())) {
    db.adminUser.email = String(newEmail).trim().toLowerCase();
  }
  if (newPassword) {
    if (String(newPassword).trim().length < 8) {
      return res.status(400).json({ error: 'New password must be at least 8 characters long' });
    }
    db.adminUser.passwordHash = bcrypt.hashSync(String(newPassword).trim(), 12);
  }

  // Increment tokenVersion to invalidate all existing local sessions
  revokedTokens.add(currentToken);
  db.adminUser.tokenVersion = (db.adminUser.tokenVersion || 1) + 1;
  saveDatabase(db);

  return res.json({
    success: true,
    reauthRequired: true,
    message: 'Admin credentials updated and existing sessions revoked. Please sign in with your new credentials.',
    user: {
      id: db.adminUser.id,
      username: db.adminUser.username,
      email: db.adminUser.email,
      role: db.adminUser.role
    }
  });
}

app.post('/api/auth/change-credentials', authenticateAdmin, requireSuperAdmin, handleChangeCredentials);
app.post('/api/auth/change-password', authenticateAdmin, requireSuperAdmin, handleChangeCredentials);

// Safe public Supabase configuration for client-side password recovery (NEVER exposes service_role or secret keys)
app.get('/api/auth/public-config', (_req: Request, res: Response) => {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  try {
    return res.status(200).json(getSafePublicSupabaseConfig());
  } catch (err: any) {
    console.warn('[PasswordRecovery] Failed to build public Supabase config:', {
      errorName: err?.name || 'Error'
    });
    return res.status(500).json({
      configured: false,
      supabaseUrl: null,
      supabaseAnonKey: null,
      useServerRecovery: false,
      configIssue: 'server_config_exception'
    });
  }
});

// Server-side Supabase recovery verification fallback (used when only service_role key is configured or access_token-only link)
app.post('/api/auth/recovery/verify', async (req: Request, res: Response) => {
  const supa = getSupabase();
  if (!supa) {
    return res.status(503).json({
      error: 'Password recovery is unavailable because Supabase is not configured on the server.'
    });
  }

  const body = req.body || {};
  const accessToken = typeof body.accessToken === 'string' ? body.accessToken.trim() : '';
  const refreshToken = typeof body.refreshToken === 'string' ? body.refreshToken.trim() : '';
  const tokenHash = typeof body.tokenHash === 'string' ? body.tokenHash.trim() : '';

  if (accessToken.length > 8192 || refreshToken.length > 4096 || tokenHash.length > 4096) {
    return res.status(400).json({ error: 'Invalid recovery parameter format.' });
  }

  if (!accessToken && !tokenHash) {
    return res.status(400).json({
      error: 'Recovery authentication parameters are missing. Please open the full link from your recovery email.'
    });
  }

  try {
    let resolvedAccessToken = accessToken;
    let resolvedRefreshToken = refreshToken;
    let verifiedUser: any = null;

    if (tokenHash) {
      const authClient = createEphemeralAuthClient();
      if (!authClient) {
        return res.status(503).json({ error: 'Authentication client unavailable.' });
      }
      const { data: otpData, error: otpErr } = await authClient.auth.verifyOtp({
        token_hash: tokenHash,
        type: 'recovery'
      });
      if (otpErr || !otpData?.user || !otpData?.session?.access_token) {
        const mapped = mapServerRecoveryError(otpErr?.message, (otpErr as any)?.code, 'server_verify_otp');
        console.warn('[PasswordRecovery] Verification failed:', {
          diagnosticCode: mapped.diagnosticCode,
          httpStatus: (otpErr as any)?.status || null
        });
        return res.status(mapped.status).json({ error: mapped.message, diagnosticCode: mapped.diagnosticCode });
      }
      verifiedUser = otpData.user;
      resolvedAccessToken = otpData.session.access_token;
      resolvedRefreshToken = otpData.session.refresh_token || '';
    } else {
      if (revokedTokens.has(resolvedAccessToken)) {
        return res.status(401).json({
          error: 'This password recovery link has already been used or revoked. Please request a new recovery link.',
          diagnosticCode: 'server_verify:token_revoked'
        });
      }

      if (isPlainPasswordSessionToken(resolvedAccessToken)) {
        return res.status(403).json({
          error: 'Invalid token type. A password recovery link is required.',
          diagnosticCode: 'server_verify:non_recovery_token'
        });
      }

      const { data: userData, error: userErr } = await supa.auth.getUser(resolvedAccessToken);
      if (userErr || !userData?.user) {
        const mapped = mapServerRecoveryError(userErr?.message, (userErr as any)?.code, 'server_get_user');
        console.warn('[PasswordRecovery] Token check failed:', {
          diagnosticCode: mapped.diagnosticCode,
          httpStatus: (userErr as any)?.status || null
        });
        return res.status(mapped.status).json({ error: mapped.message, diagnosticCode: mapped.diagnosticCode });
      }
      verifiedUser = userData.user;
    }

    const claims = decodeJwtClaimsUnsafe(resolvedAccessToken);
    const appMeta = verifiedUser.app_metadata || {};

    if (claims.session_id) {
      if (
        revokedSessionIds.has(claims.session_id) ||
        (Array.isArray(appMeta.revoked_session_ids) && appMeta.revoked_session_ids.includes(claims.session_id))
      ) {
        return res.status(401).json({
          error: 'This password recovery link has already been used. Please request a new recovery link.'
        });
      }
    }

    if (
      typeof appMeta.tokens_valid_after_sec === 'number' &&
      typeof claims.iat === 'number' &&
      claims.iat < appMeta.tokens_valid_after_sec
    ) {
      return res.status(401).json({
        error: 'This password recovery link is no longer valid because credentials were already updated.'
      });
    }

    // If registered in admin_users and explicitly disabled, block reset cleanly
    const { data: adminRecord } = await supa
      .from('admin_users')
      .select('id, is_active')
      .eq('id', verifiedUser.id)
      .maybeSingle();

    if (adminRecord && adminRecord.is_active === false) {
      return res.status(403).json({
        error: 'This administrator account has been deactivated. Contact your super administrator.'
      });
    }

    return res.json({
      valid: true,
      maskedEmail: maskEmailAddress(verifiedUser.email),
      // Only return freshly minted session tokens when exchanged from single-use tokenHash
      ...(tokenHash
        ? {
            sessionAccessToken: resolvedAccessToken,
            sessionRefreshToken: resolvedRefreshToken || undefined
          }
        : {})
    });
  } catch (err: any) {
    const mapped = mapServerRecoveryError(err?.message, err?.code, 'server_verify_exception');
    console.warn('[PasswordRecovery] Verify exception:', { diagnosticCode: mapped.diagnosticCode });
    return res.status(mapped.status).json({ error: mapped.message, diagnosticCode: mapped.diagnosticCode });
  }
});

// Server-side Supabase recovery password update fallback (never logs tokens or passwords)
app.post('/api/auth/recovery/update-password', async (req: Request, res: Response) => {
  const supa = getSupabase();
  if (!supa) {
    return res.status(503).json({
      error: 'Password recovery is unavailable because Supabase is not configured on the server.'
    });
  }

  const body = req.body || {};
  const accessToken = typeof body.accessToken === 'string' ? body.accessToken.trim() : '';
  const refreshToken = typeof body.refreshToken === 'string' ? body.refreshToken.trim() : '';
  const newPassword = body.newPassword;

  if (!accessToken || accessToken.length > 8192 || refreshToken.length > 4096) {
    return res.status(400).json({ error: 'A valid password recovery session is required.' });
  }

  const passwordErr = validateRecoveryPassword(newPassword);
  if (passwordErr) {
    return res.status(400).json({ error: passwordErr });
  }

  if (revokedTokens.has(accessToken)) {
    return res.status(401).json({
      error: 'This password recovery link has already been used. Please request a new recovery link.'
    });
  }

  if (isPlainPasswordSessionToken(accessToken)) {
    return res.status(403).json({
      error: 'Invalid token type. A password recovery link is required.'
    });
  }

  try {
    const { data: userData, error: userErr } = await supa.auth.getUser(accessToken);
    if (userErr || !userData?.user) {
      const mapped = mapServerRecoveryError(userErr?.message, (userErr as any)?.code, 'server_upd_get_user');
      return res.status(mapped.status).json({ error: mapped.message, diagnosticCode: mapped.diagnosticCode });
    }

    const user = userData.user;
    const claims = decodeJwtClaimsUnsafe(accessToken);
    const appMeta = user.app_metadata || {};

    if (claims.session_id) {
      if (
        revokedSessionIds.has(claims.session_id) ||
        (Array.isArray(appMeta.revoked_session_ids) && appMeta.revoked_session_ids.includes(claims.session_id))
      ) {
        return res.status(401).json({
          error: 'This password recovery link has already been used. Please request a new recovery link.',
          diagnosticCode: 'server_upd:session_revoked'
        });
      }
    }

    if (
      typeof appMeta.tokens_valid_after_sec === 'number' &&
      typeof claims.iat === 'number' &&
      claims.iat < appMeta.tokens_valid_after_sec
    ) {
      return res.status(401).json({
        error: 'This password recovery link is no longer valid because credentials were already updated.',
        diagnosticCode: 'server_upd:already_updated'
      });
    }

    const { data: adminRecord } = await supa
      .from('admin_users')
      .select('id, is_active')
      .eq('id', user.id)
      .maybeSingle();

    if (adminRecord && adminRecord.is_active === false) {
      return res.status(403).json({
        error: 'This administrator account has been deactivated. Contact your super administrator.',
        diagnosticCode: 'server_upd:admin_deactivated'
      });
    }

    if (refreshToken) {
      const authClient = createEphemeralAuthClient();
      if (!authClient) {
        return res.status(503).json({ error: 'Authentication client unavailable.' });
      }
      const { error: setErr } = await authClient.auth.setSession({
        access_token: accessToken,
        refresh_token: refreshToken
      });
      if (setErr) {
        const mapped = mapServerRecoveryError(setErr.message, (setErr as any)?.code, 'server_upd_set_session');
        return res.status(mapped.status).json({ error: mapped.message, diagnosticCode: mapped.diagnosticCode });
      }
      const { error: updErr } = await authClient.auth.updateUser({
        password: newPassword
      });
      if (updErr) {
        const mapped = mapServerRecoveryError(updErr.message, (updErr as any)?.code, 'server_upd_password');
        return res.status(mapped.status).json({ error: mapped.message, diagnosticCode: mapped.diagnosticCode });
      }
    } else {
      const { error: adminUpdErr } = await supa.auth.admin.updateUserById(user.id, {
        password: newPassword
      });
      if (adminUpdErr) {
        const mapped = mapServerRecoveryError(adminUpdErr.message, (adminUpdErr as any)?.code, 'server_upd_admin');
        return res.status(mapped.status).json({ error: mapped.message, diagnosticCode: mapped.diagnosticCode });
      }
    }

    // Revoke the recovery token and all prior sessions globally
    revokedTokens.add(accessToken);
    if (claims.session_id) {
      revokedSessionIds.add(claims.session_id);
    }

    const validAfterSec = Math.floor(Date.now() / 1000) + 1;
    const existingRevoked: string[] = Array.isArray(appMeta.revoked_session_ids)
      ? appMeta.revoked_session_ids
      : [];
    const updatedRevoked = claims.session_id
      ? [...new Set([...existingRevoked, claims.session_id])].slice(-20)
      : existingRevoked;

    await supa.auth.admin
      .updateUserById(user.id, {
        app_metadata: {
          ...appMeta,
          tokens_valid_after_sec: validAfterSec,
          revoked_session_ids: updatedRevoked
        }
      })
      .catch(() => {});

    await supa.auth.admin.signOut(accessToken, 'global').catch(() => {});

    const msToWait = Math.max(0, validAfterSec * 1000 - Date.now());
    if (msToWait > 0) {
      await new Promise((resolve) => setTimeout(resolve, msToWait + 50));
    }

    return res.json({
      success: true,
      message: 'Your password has been updated successfully. Please sign in with your new password.'
    });
  } catch (err: any) {
    const mapped = mapServerRecoveryError(err?.message, err?.code, 'server_upd_exception');
    console.warn('[PasswordRecovery] Update exception:', { diagnosticCode: mapped.diagnosticCode });
    return res.status(mapped.status).json({ error: mapped.message, diagnosticCode: mapped.diagnosticCode });
  }
});

// ---------------- SUPABASE ENTITY MAPPERS ----------------
function mapProductFromDb(row: any) {
  if (!row) return null;
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    category: row.category,
    subCategory: row.sub_category || '',
    shortDescription: row.short_description || '',
    fullDescription: row.full_description || '',
    images: Array.isArray(row.images) ? row.images : [],
    videoUrl: row.video_url || undefined,
    fragrances: Array.isArray(row.fragrances) ? row.fragrances : [],
    colours: Array.isArray(row.colours) ? row.colours : [],
    weight: row.weight || '',
    vessel: row.vessel || '',
    wicks: row.wicks !== undefined ? Number(row.wicks) : 1,
    burnTime: row.burn_time || undefined,
    usage: row.usage || 'Indoor use',
    countryOfOrigin: row.country_of_origin || 'India',
    waxType: row.wax_type || 'Natural soy wax',
    dimensions: row.dimensions || undefined,
    careInstructions: Array.isArray(row.care_instructions) ? row.care_instructions : [],
    featured: Boolean(row.featured),
    published: Boolean(row.published),
    order: row.display_order !== undefined ? Number(row.display_order) : 0
  };
}

function mapProductToDb(p: any) {
  return {
    id: p.id,
    slug: p.slug,
    name: p.name,
    category: p.category,
    sub_category: p.subCategory ?? p.sub_category ?? null,
    short_description: p.shortDescription ?? p.short_description ?? '',
    full_description: p.fullDescription ?? p.full_description ?? '',
    images: Array.isArray(p.images) ? p.images : [],
    video_url: p.videoUrl ?? p.video_url ?? null,
    fragrances: Array.isArray(p.fragrances) ? p.fragrances : [],
    colours: Array.isArray(p.colours) ? p.colours : [],
    weight: p.weight ?? '',
    vessel: p.vessel ?? '',
    wicks: p.wicks !== undefined ? Number(p.wicks) : 1,
    burn_time: p.burnTime ?? p.burn_time ?? null,
    usage: p.usage ?? 'Indoor use',
    country_of_origin: p.countryOfOrigin ?? p.country_of_origin ?? 'India',
    wax_type: p.waxType ?? p.wax_type ?? 'Natural soy wax',
    dimensions: p.dimensions ?? null,
    care_instructions: Array.isArray(p.careInstructions) ? p.careInstructions : (Array.isArray(p.care_instructions) ? p.care_instructions : []),
    featured: p.featured !== undefined ? Boolean(p.featured) : false,
    published: p.published !== undefined ? Boolean(p.published) : true,
    display_order: p.order !== undefined ? Number(p.order) : (p.display_order !== undefined ? Number(p.display_order) : 0)
  };
}

function mapCollectionFromDb(row: any) {
  if (!row) return null;
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    parentCategory: row.parent_category,
    description: row.description || '',
    image: row.image || '',
    order: row.display_order !== undefined ? Number(row.display_order) : 0,
    published: Boolean(row.published)
  };
}

function mapCollectionToDb(c: any) {
  return {
    id: c.id,
    slug: c.slug,
    name: c.name,
    parent_category: c.parentCategory ?? c.parent_category ?? 'Candles',
    description: c.description ?? '',
    image: c.image ?? '',
    display_order: c.order !== undefined ? Number(c.order) : (c.display_order !== undefined ? Number(c.display_order) : 0),
    published: c.published !== undefined ? Boolean(c.published) : true
  };
}

function mapFragranceFromDb(row: any) {
  if (!row) return null;
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    subTitle: row.sub_title || '',
    tagline: row.tagline || '',
    description: row.description || '',
    image: row.image || '',
    notes: row.notes || {},
    published: Boolean(row.published)
  };
}

function mapFragranceToDb(f: any) {
  return {
    id: f.id,
    slug: f.slug,
    name: f.name,
    sub_title: f.subTitle ?? f.sub_title ?? '',
    tagline: f.tagline ?? '',
    description: f.description ?? '',
    image: f.image ?? '',
    notes: f.notes ?? {},
    published: f.published !== undefined ? Boolean(f.published) : true
  };
}

function mapSectionFromDb(row: any) {
  if (!row) return null;
  return {
    id: row.id,
    page: row.page,
    sectionKey: row.section_key,
    title: row.title || '',
    subTitle: row.sub_title || undefined,
    content: row.content || '',
    secondaryContent: row.secondary_content || undefined,
    mediaUrl: row.media_url || undefined,
    mediaType: row.media_type || 'image',
    buttonText: row.button_text || undefined,
    buttonLink: row.button_link || undefined,
    secondaryButtonText: row.secondary_button_text || undefined,
    secondaryButtonLink: row.secondary_button_link || undefined,
    layout: row.layout || 'split-left',
    visible: Boolean(row.visible),
    order: row.display_order !== undefined ? Number(row.display_order) : 0
  };
}

function mapSectionToDb(s: any) {
  return {
    id: s.id,
    page: s.page,
    section_key: s.sectionKey ?? s.section_key,
    title: s.title ?? '',
    sub_title: s.subTitle ?? s.sub_title ?? null,
    content: s.content ?? '',
    secondary_content: s.secondaryContent ?? s.secondary_content ?? null,
    media_url: s.mediaUrl ?? s.media_url ?? null,
    media_type: s.mediaType ?? s.media_type ?? 'image',
    button_text: s.buttonText ?? s.button_text ?? null,
    button_link: s.buttonLink ?? s.button_link ?? null,
    secondary_button_text: s.secondaryButtonText ?? s.secondary_button_text ?? null,
    secondary_button_link: s.secondaryButtonLink ?? s.secondary_button_link ?? null,
    layout: s.layout ?? 'split-left',
    visible: s.visible !== undefined ? Boolean(s.visible) : true,
    display_order: s.order !== undefined ? Number(s.order) : (s.display_order !== undefined ? Number(s.display_order) : 0)
  };
}

function mapEnquiryFromDb(row: any) {
  if (!row) return null;
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    phone: row.phone || '',
    subject: row.subject || '',
    message: row.message || '',
    createdAt: row.created_at,
    status: row.status || 'new'
  };
}

function mapEnquiryToDb(e: any) {
  return {
    id: e.id,
    name: e.name,
    email: e.email,
    phone: e.phone ?? '',
    subject: e.subject ?? '',
    message: e.message ?? '',
    status: e.status ?? 'new'
  };
}

// ---------------- PRODUCTS ENDPOINTS ----------------
async function ensureAdminForDrafts(req: Request, res: Response): Promise<boolean> {
  if (req.query.admin !== 'true') return true;
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authorization token required to access draft items' });
    return false;
  }
  const verification = await verifyTokenIdentity(authHeader.slice(7).trim());
  if (!verification.ok) {
    res.status(verification.status).json({ error: verification.error });
    return false;
  }
  return true;
}

app.get('/api/products', async (req: Request, res: Response) => {
  if (!(await ensureAdminForDrafts(req, res))) return;
  const includeUnpublished = req.query.admin === 'true';
  const supa = getSupabaseForPublicRead(includeUnpublished);

  if (supa) {
    try {
      let query = supa.from('products').select('*');
      if (!includeUnpublished) {
        query = query.eq('published', true);
      }
      query = query.order('display_order', { ascending: true });

      const { data, error } = await query;
      if (!error && data) {
        supaPublicReadBackoffUntil = 0;
        loggedSupaPublicFallback = false;
        if (data.length === 0 && db.products && db.products.length > 0) {
          try {
            const rowsToInsert = db.products.map(mapProductToDb);
            const { data: inserted, error: insertErr } = await supa.from('products').insert(rowsToInsert).select();
            if (!insertErr && inserted && inserted.length > 0) {
              return res.json(inserted.map(mapProductFromDb));
            }
          } catch {}
        } else {
          return res.json(data.map(mapProductFromDb));
        }
      } else if (error) {
        noteSupabasePublicReadIssue(error.message);
      }
    } catch (err: any) {
      noteSupabasePublicReadIssue(err?.message);
    }
  }

  const list = includeUnpublished ? db.products : db.products.filter((p: any) => p.published);
  const sorted = [...list].sort((a: any, b: any) => (a.order || 0) - (b.order || 0));
  return res.json(sorted);
});

app.get('/api/products/:slugOrId', async (req: Request, res: Response) => {
  const { slugOrId } = req.params;
  if (!slugOrId || !/^[a-zA-Z0-9_-]+$/.test(slugOrId)) {
    return res.status(400).json({ error: 'Invalid product identifier' });
  }

  let isAdminViewer = false;
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const v = await verifyTokenIdentity(authHeader.slice(7).trim());
    isAdminViewer = v.ok;
  }

  const supa = getSupabaseForPublicRead(isAdminViewer);

  if (supa) {
    try {
      let found: any = null;
      const bySlug = await supa.from('products').select('*').eq('slug', slugOrId).maybeSingle();
      if (!bySlug.error && bySlug.data) {
        found = bySlug.data;
      } else if (bySlug.error && isNetworkErrorMessage(bySlug.error.message)) {
        noteSupabasePublicReadIssue(bySlug.error.message);
      } else {
        const byId = await supa.from('products').select('*').eq('id', slugOrId).maybeSingle();
        if (!byId.error && byId.data) {
          found = byId.data;
        }
      }

      if (found) {
        const mapped = mapProductFromDb(found);
        if (!mapped?.published && !isAdminViewer) {
          return res.status(404).json({ error: 'Product not found' });
        }
        return res.json(mapped);
      }
    } catch (err: any) {
      noteSupabasePublicReadIssue(err?.message);
    }
  }

  const product = db.products.find((p: any) => p.slug === slugOrId || p.id === slugOrId);
  if (!product || (!product.published && !isAdminViewer)) {
    return res.status(404).json({ error: 'Product not found' });
  }
  return res.json(product);
});

app.post('/api/products', authenticateAdmin, async (req: Request, res: Response) => {
  const productData = req.body;
  if (!productData.name || !productData.category) {
    return res.status(400).json({ error: 'Name and category are required' });
  }

  const id = productData.id || `prod_${Date.now()}`;
  const slug = productData.slug || productData.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/(^-|-$)/g, '');
  const newProduct = {
    ...productData,
    id,
    slug,
    order: productData.order !== undefined ? Number(productData.order) : db.products.length + 1,
    published: productData.published !== undefined ? Boolean(productData.published) : true,
    images: Array.isArray(productData.images) ? productData.images : []
  };

  const supa = getSupabase();
  if (supa) {
    try {
      const dbRow = mapProductToDb(newProduct);
      const { data, error } = await supa.from('products').upsert(dbRow).select().single();
      if (error) {
        console.error('Supabase create product error:', error);
        return res.status(400).json({ error: `Supabase database error: ${error.message}` });
      }
      if (data) {
        const mapped = mapProductFromDb(data);
        db.products.push(mapped);
        saveDatabase(db);
        return res.status(201).json(mapped);
      }
    } catch (err: any) {
      console.error('Supabase insert exception:', err);
      return res.status(500).json({ error: err.message || 'Failed to save product in Supabase' });
    }
  }

  db.products.push(newProduct);
  saveDatabase(db);
  return res.status(201).json(newProduct);
});

app.put('/api/products/:id', authenticateAdmin, async (req: Request, res: Response) => {
  const { id } = req.params;
  const productData = req.body;
  const supa = getSupabase();

  if (supa) {
    try {
      // Find existing product first if needed or merge directly
      const { data: existing } = await supa.from('products').select('*').eq('id', id).maybeSingle();
      const baseProduct = existing ? mapProductFromDb(existing) : (db.products.find((p: any) => p.id === id) || {});
      const updatedProduct = {
        ...baseProduct,
        ...productData,
        id
      };

      const dbRow = mapProductToDb(updatedProduct);
      const { data, error } = await supa.from('products').upsert(dbRow).select().single();

      if (error) {
        console.error('Supabase update product error:', error);
        return res.status(400).json({ error: `Failed to update product in Supabase: ${error.message}` });
      }

      const mapped = mapProductFromDb(data);
      const index = db.products.findIndex((p: any) => p.id === id);
      if (index !== -1) {
        db.products[index] = mapped;
      } else {
        db.products.push(mapped);
      }
      saveDatabase(db);
      return res.json(mapped);
    } catch (err: any) {
      console.error('Supabase update exception:', err);
      return res.status(500).json({ error: err.message || 'Database error while saving product' });
    }
  }

  const index = db.products.findIndex((p: any) => p.id === id);
  if (index === -1) {
    return res.status(404).json({ error: 'Product not found' });
  }

  db.products[index] = { ...db.products[index], ...productData, id };
  saveDatabase(db);
  return res.json(db.products[index]);
});

app.delete('/api/products/:id', authenticateAdmin, requireSuperAdmin, async (req: Request, res: Response) => {
  const { id } = req.params;
  const supa = getSupabase();

  if (supa) {
    try {
      const { error } = await supa.from('products').delete().eq('id', id);
      if (error) {
        console.error('Supabase delete product error:', error);
        return res.status(400).json({ error: `Failed to delete product from Supabase: ${error.message}` });
      }
    } catch (err: any) {
      console.error('Supabase delete exception:', err);
      return res.status(500).json({ error: err.message || 'Database error while deleting product' });
    }
  }

  db.products = db.products.filter((p: any) => p.id !== id);
  saveDatabase(db);
  return res.json({ success: true, message: 'Product deleted' });
});

app.post('/api/products/:id/duplicate', authenticateAdmin, async (req: Request, res: Response) => {
  const { id } = req.params;
  const supa = getSupabase();
  let source: any = null;

  if (supa) {
    const { data } = await supa.from('products').select('*').eq('id', id).maybeSingle();
    if (data) source = mapProductFromDb(data);
  }
  if (!source) {
    source = db.products.find((p: any) => p.id === id);
  }
  if (!source) {
    return res.status(404).json({ error: 'Product not found' });
  }

  const newId = `prod_${Date.now()}`;
  const duplicate = {
    ...source,
    id: newId,
    name: `${source.name} (Copy)`,
    slug: `${source.slug}-copy-${Date.now().toString().slice(-4)}`,
    published: false,
    order: (source.order || 0) + 1
  };

  if (supa) {
    try {
      const dbRow = mapProductToDb(duplicate);
      const { data, error } = await supa.from('products').insert(dbRow).select().single();
      if (error) {
        return res.status(400).json({ error: `Failed to duplicate product in Supabase: ${error.message}` });
      }
      if (data) {
        const mapped = mapProductFromDb(data);
        db.products.push(mapped);
        saveDatabase(db);
        return res.status(201).json(mapped);
      }
    } catch (err: any) {
      return res.status(500).json({ error: err.message || 'Database error while duplicating product' });
    }
  }

  db.products.push(duplicate);
  saveDatabase(db);
  return res.status(201).json(duplicate);
});

// ---------------- COLLECTIONS ENDPOINTS ----------------
app.get('/api/collections', async (req: Request, res: Response) => {
  if (!(await ensureAdminForDrafts(req, res))) return;
  const includeUnpublished = req.query.admin === 'true';
  const supa = getSupabaseForPublicRead(includeUnpublished);

  if (supa) {
    try {
      let query = supa.from('collections').select('*');
      if (!includeUnpublished) {
        query = query.eq('published', true);
      }
      query = query.order('display_order', { ascending: true });

      const { data, error } = await query;
      if (!error && data) {
        supaPublicReadBackoffUntil = 0;
        loggedSupaPublicFallback = false;
        if (data.length === 0 && db.collections && db.collections.length > 0) {
          try {
            const rows = db.collections.map(mapCollectionToDb);
            const { data: inserted, error: insertErr } = await supa.from('collections').insert(rows).select();
            if (!insertErr && inserted && inserted.length > 0) {
              return res.json(inserted.map(mapCollectionFromDb));
            }
          } catch {}
        } else {
          return res.json(data.map(mapCollectionFromDb));
        }
      } else if (error) {
        noteSupabasePublicReadIssue(error.message);
      }
    } catch (err: any) {
      noteSupabasePublicReadIssue(err?.message);
    }
  }

  const list = includeUnpublished ? db.collections : db.collections.filter((c: any) => c.published);
  const sorted = [...list].sort((a: any, b: any) => (a.order || 0) - (b.order || 0));
  return res.json(sorted);
});

app.post('/api/collections', authenticateAdmin, async (req: Request, res: Response) => {
  const { name, parentCategory, description, image, published, order } = req.body;
  if (!name || !parentCategory) {
    return res.status(400).json({ error: 'Name and parentCategory are required' });
  }

  const id = req.body.id || `col_${Date.now()}`;
  const slug = req.body.slug || name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/(^-|-$)/g, '');
  const newCol = {
    id,
    slug,
    name,
    parentCategory,
    description: description || '',
    image: image || '',
    published: published !== undefined ? Boolean(published) : true,
    order: order !== undefined ? Number(order) : db.collections.length + 1
  };

  const supa = getSupabase();
  if (supa) {
    try {
      const dbRow = mapCollectionToDb(newCol);
      const { data, error } = await supa.from('collections').upsert(dbRow).select().single();
      if (error) {
        return res.status(400).json({ error: `Failed to create collection in Supabase: ${error.message}` });
      }
      if (data) {
        const mapped = mapCollectionFromDb(data);
        db.collections.push(mapped);
        saveDatabase(db);
        return res.status(201).json(mapped);
      }
    } catch (err: any) {
      return res.status(500).json({ error: err.message || 'Database error while creating collection' });
    }
  }

  db.collections.push(newCol);
  saveDatabase(db);
  return res.status(201).json(newCol);
});

app.put('/api/collections/:id', authenticateAdmin, async (req: Request, res: Response) => {
  const { id } = req.params;
  const colData = req.body;
  const supa = getSupabase();

  if (supa) {
    try {
      const { data: existing } = await supa.from('collections').select('*').eq('id', id).maybeSingle();
      const baseCol = existing ? mapCollectionFromDb(existing) : (db.collections.find((c: any) => c.id === id) || {});
      const updatedCol = {
        ...baseCol,
        ...colData,
        id
      };

      const dbRow = mapCollectionToDb(updatedCol);
      const { data, error } = await supa.from('collections').upsert(dbRow).select().single();
      if (error) {
        return res.status(400).json({ error: `Failed to update collection in Supabase: ${error.message}` });
      }
      if (data) {
        const mapped = mapCollectionFromDb(data);
        const index = db.collections.findIndex((c: any) => c.id === id);
        if (index !== -1) db.collections[index] = mapped;
        saveDatabase(db);
        return res.json(mapped);
      }
    } catch (err: any) {
      return res.status(500).json({ error: err.message || 'Database error while updating collection' });
    }
  }

  const index = db.collections.findIndex((c: any) => c.id === id);
  if (index === -1) {
    return res.status(404).json({ error: 'Collection not found' });
  }

  db.collections[index] = { ...db.collections[index], ...colData, id };
  saveDatabase(db);
  return res.json(db.collections[index]);
});

app.delete('/api/collections/:id', authenticateAdmin, requireSuperAdmin, async (req: Request, res: Response) => {
  const { id } = req.params;
  const supa = getSupabase();

  if (supa) {
    try {
      const { error } = await supa.from('collections').delete().eq('id', id);
      if (error) {
        return res.status(400).json({ error: `Failed to delete collection in Supabase: ${error.message}` });
      }
    } catch (err: any) {
      return res.status(500).json({ error: err.message || 'Database error while deleting collection' });
    }
  }

  db.collections = db.collections.filter((c: any) => c.id !== id);
  saveDatabase(db);
  return res.json({ success: true, message: 'Collection deleted' });
});

// ---------------- FRAGRANCES ENDPOINTS ----------------
app.get('/api/fragrances', async (req: Request, res: Response) => {
  if (!(await ensureAdminForDrafts(req, res))) return;
  const includeUnpublished = req.query.admin === 'true';
  const supa = getSupabaseForPublicRead(includeUnpublished);

  if (supa) {
    try {
      let query = supa.from('fragrances').select('*');
      if (!includeUnpublished) {
        query = query.eq('published', true);
      }
      const { data, error } = await query;
      if (!error && data) {
        supaPublicReadBackoffUntil = 0;
        loggedSupaPublicFallback = false;
        if (data.length === 0 && db.fragrances && db.fragrances.length > 0) {
          try {
            const rows = db.fragrances.map(mapFragranceToDb);
            const { data: inserted, error: insertErr } = await supa.from('fragrances').insert(rows).select();
            if (!insertErr && inserted && inserted.length > 0) {
              return res.json(inserted.map(mapFragranceFromDb));
            }
          } catch {}
        } else {
          return res.json(data.map(mapFragranceFromDb));
        }
      } else if (error) {
        noteSupabasePublicReadIssue(error.message);
      }
    } catch (err: any) {
      noteSupabasePublicReadIssue(err?.message);
    }
  }

  const list = includeUnpublished ? db.fragrances : db.fragrances.filter((f: any) => f.published);
  return res.json(list);
});

app.post('/api/fragrances', authenticateAdmin, async (req: Request, res: Response) => {
  const { name, subTitle, tagline, description, image, notes, published } = req.body;
  if (!name) {
    return res.status(400).json({ error: 'Fragrance name is required' });
  }

  const id = req.body.id || `frag_${Date.now()}`;
  const slug = req.body.slug || name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/(^-|-$)/g, '');
  const newFrag = {
    id,
    slug,
    name,
    subTitle: subTitle || '',
    tagline: tagline || '',
    description: description || '',
    image: image || '',
    notes: notes || {},
    published: published !== undefined ? Boolean(published) : true
  };

  const supa = getSupabase();
  if (supa) {
    try {
      const dbRow = mapFragranceToDb(newFrag);
      const { data, error } = await supa.from('fragrances').upsert(dbRow).select().single();
      if (error) {
        return res.status(400).json({ error: `Failed to create fragrance in Supabase: ${error.message}` });
      }
      if (data) {
        const mapped = mapFragranceFromDb(data);
        db.fragrances.push(mapped);
        saveDatabase(db);
        return res.status(201).json(mapped);
      }
    } catch (err: any) {
      return res.status(500).json({ error: err.message || 'Database error while creating fragrance' });
    }
  }

  db.fragrances.push(newFrag);
  saveDatabase(db);
  return res.status(201).json(newFrag);
});

app.put('/api/fragrances/:id', authenticateAdmin, async (req: Request, res: Response) => {
  const { id } = req.params;
  const fragData = req.body;
  const supa = getSupabase();

  if (supa) {
    try {
      const { data: existing } = await supa.from('fragrances').select('*').eq('id', id).maybeSingle();
      const baseFrag = existing ? mapFragranceFromDb(existing) : (db.fragrances.find((f: any) => f.id === id) || {});
      const updatedFrag = {
        ...baseFrag,
        ...fragData,
        id
      };

      const dbRow = mapFragranceToDb(updatedFrag);
      const { data, error } = await supa.from('fragrances').upsert(dbRow).select().single();
      if (error) {
        return res.status(400).json({ error: `Failed to update fragrance in Supabase: ${error.message}` });
      }
      if (data) {
        const mapped = mapFragranceFromDb(data);
        const index = db.fragrances.findIndex((f: any) => f.id === id);
        if (index !== -1) db.fragrances[index] = mapped;
        saveDatabase(db);
        return res.json(mapped);
      }
    } catch (err: any) {
      return res.status(500).json({ error: err.message || 'Database error while updating fragrance' });
    }
  }

  const index = db.fragrances.findIndex((f: any) => f.id === id);
  if (index === -1) {
    return res.status(404).json({ error: 'Fragrance not found' });
  }

  db.fragrances[index] = { ...db.fragrances[index], ...fragData, id };
  saveDatabase(db);
  return res.json(db.fragrances[index]);
});

app.delete('/api/fragrances/:id', authenticateAdmin, requireSuperAdmin, async (req: Request, res: Response) => {
  const { id } = req.params;
  const supa = getSupabase();

  if (supa) {
    try {
      const { error } = await supa.from('fragrances').delete().eq('id', id);
      if (error) {
        return res.status(400).json({ error: `Failed to delete fragrance in Supabase: ${error.message}` });
      }
    } catch (err: any) {
      return res.status(500).json({ error: err.message || 'Database error while deleting fragrance' });
    }
  }

  db.fragrances = db.fragrances.filter((f: any) => f.id !== id);
  saveDatabase(db);
  return res.json({ success: true, message: 'Fragrance deleted' });
});

// ---------------- PAGE SECTIONS ENDPOINTS ----------------
app.get('/api/sections', async (req: Request, res: Response) => {
  if (!(await ensureAdminForDrafts(req, res))) return;
  const page = (req.query.page as string) || 'home';
  if (page === 'settings') {
    return res.status(403).json({ error: 'Forbidden' });
  }
  const includeHidden = req.query.admin === 'true';
  const supa = getSupabaseForPublicRead(includeHidden);

  if (supa) {
    try {
      let query = supa.from('page_sections').select('*').eq('page', page);
      if (!includeHidden) {
        query = query.eq('visible', true);
      }
      query = query.order('display_order', { ascending: true });

      const { data, error } = await query;
      if (!error && data) {
        supaPublicReadBackoffUntil = 0;
        loggedSupaPublicFallback = false;
        if (data.length === 0 && db.sections) {
          const defaultSections = db.sections.filter((s: any) => s.page === page);
          if (defaultSections.length > 0) {
            try {
              const rows = defaultSections.map(mapSectionToDb);
              const { data: inserted } = await supa.from('page_sections').insert(rows).select();
              if (inserted && inserted.length > 0) {
                return res.json(inserted.map(mapSectionFromDb));
              }
            } catch {}
          }
        } else {
          return res.json(data.map(mapSectionFromDb));
        }
      } else if (error) {
        noteSupabasePublicReadIssue(error.message);
      }
    } catch (err: any) {
      noteSupabasePublicReadIssue(err?.message);
    }
  }

  let list = db.sections.filter((s: any) => s.page === page);
  if (!includeHidden) {
    list = list.filter((s: any) => s.visible);
  }
  list.sort((a: any, b: any) => (a.order || 0) - (b.order || 0));
  return res.json(list);
});

app.post('/api/sections', authenticateAdmin, async (req: Request, res: Response) => {
  const sectionData = req.body;
  const id = sectionData.id || `sec_${Date.now()}`;
  const newSec = {
    ...sectionData,
    id,
    order: sectionData.order !== undefined ? Number(sectionData.order) : db.sections.length + 1,
    visible: sectionData.visible !== undefined ? Boolean(sectionData.visible) : true
  };

  const supa = getSupabase();
  if (supa) {
    try {
      const dbRow = mapSectionToDb(newSec);
      const { data, error } = await supa.from('page_sections').upsert(dbRow).select().single();
      if (error) {
        return res.status(400).json({ error: `Failed to create section in Supabase: ${error.message}` });
      }
      if (data) {
        const mapped = mapSectionFromDb(data);
        db.sections.push(mapped);
        saveDatabase(db);
        return res.status(201).json(mapped);
      }
    } catch (err: any) {
      return res.status(500).json({ error: err.message || 'Database error while creating section' });
    }
  }

  db.sections.push(newSec);
  saveDatabase(db);
  return res.status(201).json(newSec);
});

app.put('/api/sections/:id', authenticateAdmin, async (req: Request, res: Response) => {
  const { id } = req.params;
  const sectionData = req.body;
  const supa = getSupabase();

  if (supa) {
    try {
      const { data: existing } = await supa.from('page_sections').select('*').eq('id', id).maybeSingle();
      const baseSec = existing ? mapSectionFromDb(existing) : (db.sections.find((s: any) => s.id === id) || {});
      const updatedSec = {
        ...baseSec,
        ...sectionData,
        id
      };

      const dbRow = mapSectionToDb(updatedSec);
      const { data, error } = await supa.from('page_sections').upsert(dbRow).select().single();
      if (error) {
        return res.status(400).json({ error: `Failed to update section in Supabase: ${error.message}` });
      }
      if (data) {
        const mapped = mapSectionFromDb(data);
        const index = db.sections.findIndex((s: any) => s.id === id);
        if (index !== -1) db.sections[index] = mapped;
        saveDatabase(db);
        return res.json(mapped);
      }
    } catch (err: any) {
      return res.status(500).json({ error: err.message || 'Database error while updating section' });
    }
  }

  const index = db.sections.findIndex((s: any) => s.id === id);
  if (index === -1) {
    return res.status(404).json({ error: 'Section not found' });
  }

  db.sections[index] = { ...db.sections[index], ...sectionData, id };
  saveDatabase(db);
  return res.json(db.sections[index]);
});

app.post('/api/sections/reorder', authenticateAdmin, async (req: Request, res: Response) => {
  const { orderedIds } = req.body;
  const supa = getSupabase();

  if (Array.isArray(orderedIds)) {
    orderedIds.forEach((id: string, index: number) => {
      const item = db.sections.find((s: any) => s.id === id);
      if (item) item.order = index + 1;
    });
    saveDatabase(db);

    if (supa) {
      try {
        const results = await Promise.all(
          orderedIds.map((id: string, index: number) =>
            supa.from('page_sections').update({ display_order: index + 1 }).eq('id', id)
          )
        );
        const firstErr = results.find((r: any) => r?.error)?.error;
        if (firstErr) {
          return res.status(400).json({ error: `Failed to reorder sections in Supabase: ${firstErr.message}` });
        }
      } catch (err: any) {
        return res.status(500).json({ error: err.message || 'Database error while reordering sections' });
      }
    }
  }
  return res.json({ success: true });
});

app.delete('/api/sections/:id', authenticateAdmin, requireSuperAdmin, async (req: Request, res: Response) => {
  const { id } = req.params;
  const supa = getSupabase();

  if (supa) {
    try {
      const { error } = await supa.from('page_sections').delete().eq('id', id);
      if (error) {
        return res.status(400).json({ error: `Failed to delete section in Supabase: ${error.message}` });
      }
    } catch (err: any) {
      return res.status(500).json({ error: err.message || 'Database error while deleting section' });
    }
  }

  db.sections = db.sections.filter((s: any) => s.id !== id);
  saveDatabase(db);
  return res.json({ success: true, message: 'Section deleted' });
});

// ---------------- SETTINGS & DESIGN ENDPOINTS ----------------
app.get('/api/settings', async (req: Request, res: Response) => {
  const supa = getSupabaseForPublicRead(false);
  if (supa) {
    try {
      const { data, error } = await supa
        .from('page_sections')
        .select('*')
        .eq('page', 'settings')
        .eq('section_key', 'brand_settings')
        .maybeSingle();

      if (error) {
        noteSupabasePublicReadIssue(error.message);
      } else if (data && data.content) {
        supaPublicReadBackoffUntil = 0;
        loggedSupaPublicFallback = false;
        try {
          const parsed = JSON.parse(data.content);
          return res.json({
            global: { ...db.globalSettings, ...(parsed.global || {}) },
            design: { ...db.designSettings, ...(parsed.design || {}) }
          });
        } catch (e) {}
      }
    } catch (err: any) {
      noteSupabasePublicReadIssue(err?.message);
    }
  }

  return res.json({
    global: db.globalSettings,
    design: db.designSettings
  });
});

app.put('/api/settings', authenticateAdmin, requireSuperAdmin, async (req: Request, res: Response) => {
  if (req.body.global) {
    db.globalSettings = { ...db.globalSettings, ...req.body.global };
  }
  if (req.body.design) {
    db.designSettings = { ...db.designSettings, ...req.body.design };
  }

  const supa = getSupabase();
  if (supa) {
    try {
      const { error } = await supa.from('page_sections').upsert({
        id: 'sec_settings_brand',
        page: 'settings',
        section_key: 'brand_settings',
        title: 'Global Brand & Design Configuration',
        content: JSON.stringify({
          global: db.globalSettings,
          design: db.designSettings
        }),
        layout: 'full',
        visible: true,
        display_order: 0
      });
      if (error) {
        return res.status(400).json({ error: `Failed to save settings in Supabase: ${error.message}` });
      }
    } catch (err: any) {
      return res.status(500).json({ error: err.message || 'Database error while saving settings' });
    }
  }

  saveDatabase(db);
  return res.json({
    global: db.globalSettings,
    design: db.designSettings
  });
});

// ---------------- MEDIA LIBRARY ENDPOINTS ----------------
app.get('/api/media', authenticateAdmin, (req: Request, res: Response) => {
  return res.json(db.mediaItems);
});

const ALLOWED_IMAGE_MIMES: Record<string, string> = {
  'image/jpeg': 'jpg',
  'image/jpg': 'jpg',
  'image/png': 'png',
  'image/webp': 'webp',
  'image/gif': 'gif',
  'video/mp4': 'mp4',
  'video/webm': 'webm'
};

app.post('/api/media/upload', authenticateAdmin, async (req: Request, res: Response) => {
  const { name, dataUrl, folder, type } = req.body;
  if (!dataUrl || !name || typeof dataUrl !== 'string' || typeof name !== 'string') {
    return res.status(400).json({ error: 'Name and dataUrl are required' });
  }

  const supa = getSupabase();
  let fileUrl = dataUrl;

  try {
    if (dataUrl.startsWith('data:')) {
      const matches = dataUrl.match(/^data:([a-zA-Z0-9]+\/[a-zA-Z0-9.+-]+);base64,(.+)$/);
      if (!matches || matches.length !== 3) {
        return res.status(400).json({ error: 'Invalid media payload format' });
      }
      const mimeType = matches[1].toLowerCase();
      const ext = ALLOWED_IMAGE_MIMES[mimeType];
      if (!ext) {
        return res.status(400).json({ error: 'Unsupported media file type. Allowed: PNG, JPG, WEBP, GIF, MP4, WEBM.' });
      }

      const cleanName = name.replace(/[^a-zA-Z0-9]/g, '_').slice(0, 60) || 'asset';
      const filename = `media_${Date.now()}_${cleanName}.${ext}`;

      // Attempt Supabase Storage Upload if configured
      if (supa) {
        try {
          const buffer = Buffer.from(matches[2], 'base64');
          let { data: uploadData, error: uploadErr } = await supa.storage
            .from('immerse-lume-media')
            .upload(filename, buffer, {
              contentType: mimeType,
              upsert: true
            });

          // If bucket does not exist yet, auto-create public bucket and retry once
          if (uploadErr && /bucket/i.test(uploadErr.message || '')) {
            await supa.storage.createBucket('immerse-lume-media', { public: true }).catch(() => {});
            const retry = await supa.storage
              .from('immerse-lume-media')
              .upload(filename, buffer, {
                contentType: mimeType,
                upsert: true
              });
            uploadData = retry.data;
            uploadErr = retry.error;
          }

          if (!uploadErr && uploadData) {
            const { data: publicUrlData } = supa.storage
              .from('immerse-lume-media')
              .getPublicUrl(filename);
            if (publicUrlData?.publicUrl) {
              fileUrl = publicUrlData.publicUrl;
            }
          } else {
            console.warn('Supabase storage bucket upload notice (using inline media):', uploadErr?.message);
            fileUrl = dataUrl;
          }
        } catch (storageErr) {
          console.warn('Storage upload error, using dataUrl fallback:', storageErr);
          fileUrl = dataUrl;
        }
      } else {
        // Local filesystem fallback with strict path confinement
        try {
          const baseDir = path.resolve(UPLOADS_DIR);
          const resolvedPath = path.resolve(baseDir, filename);
          if (resolvedPath.startsWith(baseDir + path.sep)) {
            fs.writeFileSync(resolvedPath, Buffer.from(matches[2], 'base64'));
            fileUrl = `/uploads/${filename}`;
          }
        } catch {
          fileUrl = dataUrl;
        }
      }
    } else if (!/^https?:\/\//i.test(dataUrl) && !dataUrl.startsWith('/assets/')) {
      return res.status(400).json({ error: 'Invalid media URL scheme' });
    }

    const newMedia = {
      id: `med_${Date.now()}`,
      name,
      url: fileUrl,
      type: type || 'image',
      folder: folder || 'General',
      size: `${Math.round((dataUrl.length * 0.75) / 1024)} KB`,
      createdAt: new Date().toISOString()
    };

    db.mediaItems.unshift(newMedia);
    saveDatabase(db);
    return res.status(201).json(newMedia);
  } catch (err: any) {
    return res.status(500).json({ error: err.message || 'Failed to upload media' });
  }
});

app.delete('/api/media/:id', authenticateAdmin, requireSuperAdmin, (req: Request, res: Response) => {
  const { id } = req.params;
  db.mediaItems = db.mediaItems.filter((m: any) => m.id !== id);
  saveDatabase(db);
  return res.json({ success: true, message: 'Media item removed' });
});

// ---------------- ENQUIRIES (CONTACT) ENDPOINTS ----------------
app.post('/api/enquiries', async (req: Request, res: Response) => {
  const { name, email, phone, subject, message } = req.body;
  if (!name || !email || !message) {
    return res.status(400).json({ error: 'Name, email, and message are required' });
  }

  const newEnquiry = {
    id: `enq_${Date.now()}`,
    name,
    email,
    phone: phone || '',
    subject: subject || 'General Brand Enquiry',
    message,
    createdAt: new Date().toISOString(),
    status: 'new'
  };

  const supa = getSupabase();
  if (supa) {
    try {
      const dbRow = mapEnquiryToDb(newEnquiry);
      await supa.from('enquiries').insert(dbRow);
    } catch (err) {
      console.warn('Supabase enquiry save error:', err);
    }
  }

  db.enquiries.unshift(newEnquiry);
  saveDatabase(db);
  return res.status(201).json({ success: true, message: 'Thank you for your enquiry. Our concierge will be in touch shortly.' });
});

app.get('/api/enquiries', authenticateAdmin, async (req: Request, res: Response) => {
  const supa = getSupabase();
  if (supa) {
    try {
      const { data, error } = await supa
        .from('enquiries')
        .select('*')
        .order('created_at', { ascending: false });

      if (!error && data) {
        return res.json(data.map(mapEnquiryFromDb));
      }
    } catch (err) {
      console.warn('Supabase enquiries query error:', err);
    }
  }

  return res.json(db.enquiries);
});

app.put('/api/enquiries/:id/status', authenticateAdmin, async (req: Request, res: Response) => {
  const { id } = req.params;
  const { status } = req.body;

  const supa = getSupabase();
  if (supa) {
    try {
      const { data, error } = await supa.from('enquiries').update({ status }).eq('id', id).select().maybeSingle();
      if (error) {
        return res.status(400).json({ error: `Failed to update enquiry status in Supabase: ${error.message}` });
      }
      if (!data) {
        return res.status(404).json({ error: 'Enquiry not found' });
      }
      const mapped = mapEnquiryFromDb(data);
      const localEnq = db.enquiries.find((e: any) => e.id === id);
      if (localEnq) {
        localEnq.status = status;
        saveDatabase(db);
      }
      return res.json(mapped);
    } catch (err: any) {
      return res.status(500).json({ error: err.message || 'Database error while updating enquiry status' });
    }
  }

  const enquiry = db.enquiries.find((e: any) => e.id === id);
  if (!enquiry) {
    return res.status(404).json({ error: 'Enquiry not found' });
  }
  enquiry.status = status;
  saveDatabase(db);
  return res.json(enquiry);
});

// Supabase Status & SQL Schema Generator (Protected - Super Admin only)
app.get('/api/supabase/status', authenticateAdmin, requireSuperAdmin, (req: Request, res: Response) => {
  const hasUrl = !!process.env.SUPABASE_URL;
  const hasKey = !!(process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_KEY);

  const sqlSchema = `-- ===================================================
-- IMMERSE LUME — SUPABASE POSTGRESQL RELATIONAL SCHEMA
-- Fully Idempotent Migration with Hardened Role-Based RLS
-- ===================================================

-- 1. Dedicated Admin Access Control Table
CREATE TABLE IF NOT EXISTS admin_users (
  id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  email TEXT UNIQUE NOT NULL,
  role TEXT NOT NULL DEFAULT 'super_admin' CHECK (role IN ('super_admin', 'editor')),
  is_active BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ DEFAULT now()
);

-- 2. Catalogue & Content Tables
CREATE TABLE IF NOT EXISTS products (
  id TEXT PRIMARY KEY,
  slug TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  sub_category TEXT,
  short_description TEXT,
  full_description TEXT,
  images JSONB DEFAULT '[]'::jsonb,
  video_url TEXT,
  fragrances JSONB DEFAULT '[]'::jsonb,
  colours JSONB DEFAULT '[]'::jsonb,
  weight TEXT,
  vessel TEXT,
  wicks INT DEFAULT 1,
  burn_time TEXT,
  usage TEXT DEFAULT 'Indoor use',
  country_of_origin TEXT DEFAULT 'India',
  wax_type TEXT DEFAULT 'Natural soy wax',
  dimensions TEXT,
  care_instructions JSONB DEFAULT '[]'::jsonb,
  featured BOOLEAN DEFAULT false,
  published BOOLEAN DEFAULT true,
  display_order INT DEFAULT 0,
  created_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS collections (
  id TEXT PRIMARY KEY,
  slug TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  parent_category TEXT NOT NULL,
  description TEXT,
  image TEXT,
  display_order INT DEFAULT 0,
  published BOOLEAN DEFAULT true,
  created_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS fragrances (
  id TEXT PRIMARY KEY,
  slug TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  sub_title TEXT,
  tagline TEXT,
  description TEXT,
  image TEXT,
  notes JSONB DEFAULT '{}'::jsonb,
  published BOOLEAN DEFAULT true,
  created_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS page_sections (
  id TEXT PRIMARY KEY,
  page TEXT NOT NULL,
  section_key TEXT NOT NULL,
  title TEXT,
  sub_title TEXT,
  content TEXT,
  secondary_content TEXT,
  media_url TEXT,
  media_type TEXT DEFAULT 'image',
  button_text TEXT,
  button_link TEXT,
  secondary_button_text TEXT,
  secondary_button_link TEXT,
  layout TEXT DEFAULT 'split-left',
  visible BOOLEAN DEFAULT true,
  display_order INT DEFAULT 0,
  created_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS enquiries (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  phone TEXT,
  subject TEXT,
  message TEXT NOT NULL,
  status TEXT DEFAULT 'new',
  created_at TIMESTAMPTZ DEFAULT now()
);

-- 3. Enable Row Level Security (RLS) on all tables
ALTER TABLE admin_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE products ENABLE ROW LEVEL SECURITY;
ALTER TABLE collections ENABLE ROW LEVEL SECURITY;
ALTER TABLE fragrances ENABLE ROW LEVEL SECURITY;
ALTER TABLE page_sections ENABLE ROW LEVEL SECURITY;
ALTER TABLE enquiries ENABLE ROW LEVEL SECURITY;

-- 4. Security Definer Authorization Functions (Fast & Secure)
CREATE OR REPLACE FUNCTION is_admin()
RETURNS BOOLEAN
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
STABLE
AS $$
  SELECT EXISTS (
    SELECT 1 FROM admin_users
    WHERE id = auth.uid()
      AND is_active = true
  );
$$;

CREATE OR REPLACE FUNCTION is_super_admin()
RETURNS BOOLEAN
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
STABLE
AS $$
  SELECT EXISTS (
    SELECT 1 FROM admin_users
    WHERE id = auth.uid()
      AND role = 'super_admin'
      AND is_active = true
  );
$$;

-- 5. Idempotent Policy Cleanup (Safely drop prior policies if re-running)
DROP POLICY IF EXISTS "Admins can view admin_users" ON admin_users;
DROP POLICY IF EXISTS "Super admins can manage admin_users" ON admin_users;
DROP POLICY IF EXISTS "Public read published products" ON products;
DROP POLICY IF EXISTS "Admins full access products" ON products;
DROP POLICY IF EXISTS "Admins manage products" ON products;
DROP POLICY IF EXISTS "Public read published collections" ON collections;
DROP POLICY IF EXISTS "Admins full access collections" ON collections;
DROP POLICY IF EXISTS "Admins manage collections" ON collections;
DROP POLICY IF EXISTS "Public read published fragrances" ON fragrances;
DROP POLICY IF EXISTS "Admins full access fragrances" ON fragrances;
DROP POLICY IF EXISTS "Admins manage fragrances" ON fragrances;
DROP POLICY IF EXISTS "Public read visible sections" ON page_sections;
DROP POLICY IF EXISTS "Admins full access page_sections" ON page_sections;
DROP POLICY IF EXISTS "Admins manage page_sections" ON page_sections;
DROP POLICY IF EXISTS "Public can submit enquiries" ON enquiries;
DROP POLICY IF EXISTS "Admins full access enquiries" ON enquiries;
DROP POLICY IF EXISTS "Admins manage enquiries" ON enquiries;

-- 6. Granular Least-Privilege Policies
CREATE POLICY "Admins can view admin_users" ON admin_users
  FOR SELECT TO authenticated
  USING (is_admin());

CREATE POLICY "Super admins can manage admin_users" ON admin_users
  FOR ALL TO authenticated
  USING (is_super_admin())
  WITH CHECK (is_super_admin());

CREATE POLICY "Public read published products" ON products
  FOR SELECT
  USING (published = true);

CREATE POLICY "Admins manage products" ON products
  FOR ALL TO authenticated
  USING (is_admin())
  WITH CHECK (is_admin());

CREATE POLICY "Public read published collections" ON collections
  FOR SELECT
  USING (published = true);

CREATE POLICY "Admins manage collections" ON collections
  FOR ALL TO authenticated
  USING (is_admin())
  WITH CHECK (is_admin());

CREATE POLICY "Public read published fragrances" ON fragrances
  FOR SELECT
  USING (published = true);

CREATE POLICY "Admins manage fragrances" ON fragrances
  FOR ALL TO authenticated
  USING (is_admin())
  WITH CHECK (is_admin());

CREATE POLICY "Public read visible sections" ON page_sections
  FOR SELECT
  USING (visible = true);

CREATE POLICY "Admins manage page_sections" ON page_sections
  FOR ALL TO authenticated
  USING (is_admin())
  WITH CHECK (is_admin());

CREATE POLICY "Public can submit enquiries" ON enquiries
  FOR INSERT
  WITH CHECK (true);

CREATE POLICY "Admins manage enquiries" ON enquiries
  FOR ALL TO authenticated
  USING (is_admin())
  WITH CHECK (is_admin());
`;

  return res.json({
    configured: hasUrl && hasKey,
    supabaseUrl: process.env.SUPABASE_URL || null,
    storageBucket: 'immerse-lume-media',
    schemaSql: sqlSchema,
    message: hasUrl && hasKey 
      ? 'Supabase backend is configured and active via server-side environment credentials.'
      : 'Supabase credentials are not detected in environment variables. The application is running on its built-in persistent disk JSON database engine with full REST API support, secure bcrypt/JWT auth, and complete CRUD capabilities. You can link Supabase anytime by adding SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY.'
  });
});
