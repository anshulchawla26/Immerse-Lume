import { Product, Collection, Fragrance, PageSection, GlobalSettings, DesignSettings, MediaItem, ContactEnquiry } from '../types';
import {
  INITIAL_PRODUCTS,
  INITIAL_COLLECTIONS,
  INITIAL_FRAGRANCES,
  INITIAL_SECTIONS,
  INITIAL_GLOBAL_SETTINGS,
  INITIAL_DESIGN_SETTINGS
} from '../data/initialData';

// Legacy localStorage keys purged on load/logout (tokens and PII are NEVER persisted in browser storage)
const LEGACY_KEYS = [
  'immerse_lume_admin_token',
  'immerse_lume_admin_user',
  'immerse_lume_admin_custom_password',
  'immerse_lume_admin_custom_username',
  'immerse_lume_admin_custom_email',
  'immerse_lume_enquiries'
];

function scrubLegacyStorage() {
  try {
    LEGACY_KEYS.forEach((key) => localStorage.removeItem(key));
  } catch {
    // Ignore storage access errors
  }
}
scrubLegacyStorage();

// Strict in-memory authentication token (cleared on reload, logout, 401, or credential change)
let memoryAuthToken: string | null = null;
let authFailureCallback: (() => void) | null = null;

export function setAuthFailureHandler(handler: (() => void) | null) {
  authFailureCallback = handler;
}

export function getAuthToken(): string | null {
  return memoryAuthToken;
}

export function setAuthToken(token: string) {
  memoryAuthToken = token;
}

export function removeAuthToken() {
  memoryAuthToken = null;
  scrubLegacyStorage();
}

function getAuthHeaders(includeJsonContentType = true): HeadersInit {
  const token = getAuthToken();
  return {
    ...(includeJsonContentType ? { 'Content-Type': 'application/json' } : {}),
    ...(token ? { Authorization: `Bearer ${token}` } : {})
  };
}

async function parseErrorResponse(res: Response, fallbackMsg: string): Promise<string> {
  const data = await res.json().catch(() => ({}));
  const msg = data?.error || fallbackMsg;

  if (res.status === 401) {
    removeAuthToken();
    authFailureCallback?.();
  } else if (
    res.status === 403 &&
    /not registered|disabled|deactivated|revoked|Invalid session authority/i.test(msg)
  ) {
    removeAuthToken();
    authFailureCallback?.();
  }

  return msg;
}

// ---------------- PUBLIC CATALOG CACHE HELPERS ----------------
function getStorage<T>(key: string, fallback: T): T {
  try {
    const item = localStorage.getItem(key);
    if (!item) return fallback;
    return JSON.parse(item);
  } catch {
    return fallback;
  }
}

function setStorage<T>(key: string, value: T): void {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch (e) {
    console.warn('LocalStorage save failed', e);
  }
}

// ---------------- AUTH API ----------------
export interface SetupStatusResponse {
  supabaseConfigured: boolean;
  needsSetup: boolean;
  productionBlocked: boolean;
}

export async function fetchSetupStatus(): Promise<SetupStatusResponse> {
  const res = await fetch('/api/auth/setup-status', { cache: 'no-store' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || 'Failed to check authentication configuration');
  }
  return data;
}

export async function setupInitialAdmin(payload: { email: string; username?: string; password: string }) {
  const res = await fetch('/api/auth/setup', {
    method: 'POST',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: payload.email.trim(),
      username: payload.username?.trim(),
      password: payload.password
    })
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || 'Failed to initialize administrator account');
  }

  if (data.token) {
    setAuthToken(data.token);
  }
  scrubLegacyStorage();
  return data;
}

export async function loginUser(identifier: string, password: string) {
  const cleanIdentifier = identifier.trim();
  const res = await fetch('/api/auth/login', {
    method: 'POST',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: cleanIdentifier,
      username: cleanIdentifier,
      password
    })
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || 'Invalid email or password');
  }

  if (!data.token || !data.user) {
    throw new Error('Authentication server did not return a valid session');
  }

  setAuthToken(data.token);
  scrubLegacyStorage();
  return data;
}

export async function logoutUser() {
  const token = getAuthToken();
  if (token) {
    try {
      await fetch('/api/auth/logout', {
        method: 'POST',
        cache: 'no-store',
        headers: { Authorization: `Bearer ${token}` }
      });
    } catch {
      // Proceed with local token cleanup even if request fails
    }
  }
  removeAuthToken();
}

export async function fetchCurrentUser() {
  const token = getAuthToken();
  if (!token) return null;

  try {
    const res = await fetch('/api/auth/me', {
      cache: 'no-store',
      headers: getAuthHeaders(false)
    });
    if (res.ok) {
      return await res.json();
    }
    removeAuthToken();
    return null;
  } catch {
    removeAuthToken();
    return null;
  }
}

export interface UpdateCredentialsPayload {
  currentPassword: string;
  newUsername?: string;
  newEmail?: string;
  newPassword?: string;
}

export async function updateAdminCredentials(payload: UpdateCredentialsPayload) {
  const { currentPassword, newUsername, newEmail, newPassword } = payload;
  const cleanCurrentPass = String(currentPassword || '').trim();

  if (!cleanCurrentPass) {
    throw new Error('Current password is required to verify your identity');
  }

  const res = await fetch('/api/auth/change-credentials', {
    method: 'POST',
    cache: 'no-store',
    headers: getAuthHeaders(),
    body: JSON.stringify({
      currentPassword: cleanCurrentPass,
      newUsername: newUsername ? newUsername.trim() : undefined,
      newEmail: newEmail ? newEmail.trim() : undefined,
      newPassword: newPassword ? newPassword.trim() : undefined
    })
  });

  if (!res.ok) {
    const msg = await parseErrorResponse(res, 'Failed to update admin credentials');
    throw new Error(msg);
  }

  const data = await res.json().catch(() => ({}));
  if (data.reauthRequired) {
    removeAuthToken();
  } else if (data.token) {
    setAuthToken(data.token);
  }

  return data;
}

export async function changeAdminPassword(currentPassword: string, newPassword: string) {
  return updateAdminCredentials({ currentPassword, newPassword });
}

// ---------------- PRODUCTS API ----------------
export async function fetchProducts(admin = false): Promise<Product[]> {
  if (admin) {
    const res = await fetch('/api/products?admin=true', {
      cache: 'no-store',
      headers: getAuthHeaders(false)
    });
    if (!res.ok) {
      throw new Error(await parseErrorResponse(res, 'Failed to load products'));
    }
    return await res.json();
  }

  try {
    const res = await fetch('/api/products?admin=false', { cache: 'no-store' });
    if (res.ok) {
      const data = await res.json();
      if (Array.isArray(data)) {
        setStorage('immerse_lume_products', data);
        return data;
      }
    }
  } catch (err) {
    console.warn('fetchProducts API offline, using cached/initial catalog:', err);
  }
  return getStorage<Product[]>('immerse_lume_products', INITIAL_PRODUCTS);
}

export async function fetchProductBySlug(slug: string): Promise<Product> {
  try {
    const res = await fetch(`/api/products/${encodeURIComponent(slug)}`, { cache: 'no-store' });
    if (res.ok) return await res.json();
  } catch (err) {
    console.warn('fetchProductBySlug API offline, checking local products:', err);
  }
  const products = getStorage<Product[]>('immerse_lume_products', INITIAL_PRODUCTS);
  const found = products.find((p) => p.slug === slug);
  if (!found) throw new Error('Product not found');
  return found;
}

export async function createProduct(product: Partial<Product>): Promise<Product> {
  const res = await fetch('/api/products', {
    method: 'POST',
    cache: 'no-store',
    headers: getAuthHeaders(),
    body: JSON.stringify(product)
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to create product'));
  }
  const created: Product = await res.json();
  const current = getStorage<Product[]>('immerse_lume_products', INITIAL_PRODUCTS);
  setStorage('immerse_lume_products', [...current, created]);
  return created;
}

export async function updateProduct(id: string, product: Partial<Product>): Promise<Product> {
  const res = await fetch(`/api/products/${encodeURIComponent(id)}`, {
    method: 'PUT',
    cache: 'no-store',
    headers: getAuthHeaders(),
    body: JSON.stringify(product)
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to update product'));
  }
  const updated: Product = await res.json();
  const current = getStorage<Product[]>('immerse_lume_products', INITIAL_PRODUCTS);
  const updatedList = current.map((p) => (p.id === id ? updated : p));
  if (!updatedList.some((p) => p.id === id)) updatedList.push(updated);
  setStorage('immerse_lume_products', updatedList);
  return updated;
}

export async function deleteProduct(id: string): Promise<void> {
  const res = await fetch(`/api/products/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    cache: 'no-store',
    headers: getAuthHeaders(false)
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to delete product'));
  }
  const current = getStorage<Product[]>('immerse_lume_products', INITIAL_PRODUCTS);
  setStorage('immerse_lume_products', current.filter((p) => p.id !== id));
}

export async function duplicateProduct(id: string): Promise<Product> {
  const res = await fetch(`/api/products/${encodeURIComponent(id)}/duplicate`, {
    method: 'POST',
    cache: 'no-store',
    headers: getAuthHeaders(false)
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to duplicate product'));
  }
  const cloned: Product = await res.json();
  const current = getStorage<Product[]>('immerse_lume_products', INITIAL_PRODUCTS);
  setStorage('immerse_lume_products', [...current, cloned]);
  return cloned;
}

// ---------------- COLLECTIONS API ----------------
export async function fetchCollections(admin = false): Promise<Collection[]> {
  if (admin) {
    const res = await fetch('/api/collections?admin=true', {
      cache: 'no-store',
      headers: getAuthHeaders(false)
    });
    if (!res.ok) {
      throw new Error(await parseErrorResponse(res, 'Failed to load collections'));
    }
    return await res.json();
  }

  try {
    const res = await fetch('/api/collections?admin=false', { cache: 'no-store' });
    if (res.ok) {
      const data = await res.json();
      if (Array.isArray(data)) {
        setStorage('immerse_lume_collections', data);
        return data;
      }
    }
  } catch (err) {
    console.warn('fetchCollections API offline, using cached collections:', err);
  }
  return getStorage<Collection[]>('immerse_lume_collections', INITIAL_COLLECTIONS);
}

export async function createCollection(collection: Partial<Collection>): Promise<Collection> {
  const res = await fetch('/api/collections', {
    method: 'POST',
    cache: 'no-store',
    headers: getAuthHeaders(),
    body: JSON.stringify(collection)
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to create collection'));
  }
  const created: Collection = await res.json();
  const list = getStorage<Collection[]>('immerse_lume_collections', INITIAL_COLLECTIONS);
  setStorage('immerse_lume_collections', [...list, created]);
  return created;
}

export async function updateCollection(id: string, collection: Partial<Collection>): Promise<Collection> {
  const res = await fetch(`/api/collections/${encodeURIComponent(id)}`, {
    method: 'PUT',
    cache: 'no-store',
    headers: getAuthHeaders(),
    body: JSON.stringify(collection)
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to update collection'));
  }
  const updated: Collection = await res.json();
  const list = getStorage<Collection[]>('immerse_lume_collections', INITIAL_COLLECTIONS);
  setStorage('immerse_lume_collections', list.map((c) => (c.id === id ? updated : c)));
  return updated;
}

export async function deleteCollection(id: string): Promise<void> {
  const res = await fetch(`/api/collections/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    cache: 'no-store',
    headers: getAuthHeaders(false)
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to delete collection'));
  }
  const list = getStorage<Collection[]>('immerse_lume_collections', INITIAL_COLLECTIONS);
  setStorage('immerse_lume_collections', list.filter((c) => c.id !== id));
}

// ---------------- FRAGRANCES API ----------------
export async function fetchFragrances(admin = false): Promise<Fragrance[]> {
  if (admin) {
    const res = await fetch('/api/fragrances?admin=true', {
      cache: 'no-store',
      headers: getAuthHeaders(false)
    });
    if (!res.ok) {
      throw new Error(await parseErrorResponse(res, 'Failed to load fragrances'));
    }
    return await res.json();
  }

  try {
    const res = await fetch('/api/fragrances?admin=false', { cache: 'no-store' });
    if (res.ok) {
      const data = await res.json();
      if (Array.isArray(data)) {
        setStorage('immerse_lume_fragrances', data);
        return data;
      }
    }
  } catch (err) {
    console.warn('fetchFragrances API offline, using cached fragrances:', err);
  }
  return getStorage<Fragrance[]>('immerse_lume_fragrances', INITIAL_FRAGRANCES);
}

export async function createFragrance(fragrance: Partial<Fragrance>): Promise<Fragrance> {
  const res = await fetch('/api/fragrances', {
    method: 'POST',
    cache: 'no-store',
    headers: getAuthHeaders(),
    body: JSON.stringify(fragrance)
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to create fragrance'));
  }
  const created: Fragrance = await res.json();
  const list = getStorage<Fragrance[]>('immerse_lume_fragrances', INITIAL_FRAGRANCES);
  setStorage('immerse_lume_fragrances', [...list, created]);
  return created;
}

export async function updateFragrance(id: string, fragrance: Partial<Fragrance>): Promise<Fragrance> {
  const res = await fetch(`/api/fragrances/${encodeURIComponent(id)}`, {
    method: 'PUT',
    cache: 'no-store',
    headers: getAuthHeaders(),
    body: JSON.stringify(fragrance)
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to update fragrance'));
  }
  const updated: Fragrance = await res.json();
  const list = getStorage<Fragrance[]>('immerse_lume_fragrances', INITIAL_FRAGRANCES);
  setStorage('immerse_lume_fragrances', list.map((f) => (f.id === id ? updated : f)));
  return updated;
}

export async function deleteFragrance(id: string): Promise<void> {
  const res = await fetch(`/api/fragrances/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    cache: 'no-store',
    headers: getAuthHeaders(false)
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to delete fragrance'));
  }
  const list = getStorage<Fragrance[]>('immerse_lume_fragrances', INITIAL_FRAGRANCES);
  setStorage('immerse_lume_fragrances', list.filter((f) => f.id !== id));
}

// ---------------- SECTIONS API ----------------
export async function fetchSections(page = 'home', admin = false): Promise<PageSection[]> {
  if (admin) {
    const res = await fetch(`/api/sections?page=${encodeURIComponent(page)}&admin=true`, {
      cache: 'no-store',
      headers: getAuthHeaders(false)
    });
    if (!res.ok) {
      throw new Error(await parseErrorResponse(res, 'Failed to load page sections'));
    }
    return await res.json();
  }

  try {
    const res = await fetch(`/api/sections?page=${encodeURIComponent(page)}&admin=false`, { cache: 'no-store' });
    if (res.ok) {
      const data = await res.json();
      if (Array.isArray(data)) {
        setStorage(`immerse_lume_sections_${page}`, data);
        return data;
      }
    }
  } catch (err) {
    console.warn('fetchSections API offline, using cached sections:', err);
  }
  return getStorage<PageSection[]>(`immerse_lume_sections_${page}`, INITIAL_SECTIONS);
}

export async function createSection(section: Partial<PageSection>): Promise<PageSection> {
  const res = await fetch('/api/sections', {
    method: 'POST',
    cache: 'no-store',
    headers: getAuthHeaders(),
    body: JSON.stringify(section)
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to create section'));
  }
  const created: PageSection = await res.json();
  const page = created.page || 'home';
  const list = getStorage<PageSection[]>(`immerse_lume_sections_${page}`, INITIAL_SECTIONS);
  setStorage(`immerse_lume_sections_${page}`, [...list, created]);
  return created;
}

export async function updateSection(id: string, section: Partial<PageSection>): Promise<PageSection> {
  const res = await fetch(`/api/sections/${encodeURIComponent(id)}`, {
    method: 'PUT',
    cache: 'no-store',
    headers: getAuthHeaders(),
    body: JSON.stringify(section)
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to update section'));
  }
  const updated: PageSection = await res.json();
  const page = updated.page || section.page || 'home';
  const list = getStorage<PageSection[]>(`immerse_lume_sections_${page}`, INITIAL_SECTIONS);
  setStorage(`immerse_lume_sections_${page}`, list.map((s) => (s.id === id ? updated : s)));
  return updated;
}

export async function reorderSections(orderedIds: string[]): Promise<void> {
  const res = await fetch('/api/sections/reorder', {
    method: 'POST',
    cache: 'no-store',
    headers: getAuthHeaders(),
    body: JSON.stringify({ orderedIds })
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to reorder sections'));
  }
}

export async function deleteSection(id: string): Promise<void> {
  const res = await fetch(`/api/sections/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    cache: 'no-store',
    headers: getAuthHeaders(false)
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to delete section'));
  }
  const list = getStorage<PageSection[]>('immerse_lume_sections_home', INITIAL_SECTIONS);
  setStorage('immerse_lume_sections_home', list.filter((s) => s.id !== id));
}

// ---------------- SETTINGS API ----------------
export async function fetchSettings(): Promise<{ global: GlobalSettings; design: DesignSettings }> {
  try {
    const res = await fetch('/api/settings', { cache: 'no-store' });
    if (res.ok) {
      const data = await res.json();
      if (data && data.global && data.design) {
        setStorage('immerse_lume_settings_global', data.global);
        setStorage('immerse_lume_settings_design', data.design);
        return data;
      }
    }
  } catch (err) {
    console.warn('fetchSettings API offline, using cached settings:', err);
  }

  return {
    global: getStorage<GlobalSettings>('immerse_lume_settings_global', INITIAL_GLOBAL_SETTINGS),
    design: getStorage<DesignSettings>('immerse_lume_settings_design', INITIAL_DESIGN_SETTINGS)
  };
}

export async function updateSettings(data: { global?: Partial<GlobalSettings>; design?: Partial<DesignSettings> }) {
  const res = await fetch('/api/settings', {
    method: 'PUT',
    cache: 'no-store',
    headers: getAuthHeaders(),
    body: JSON.stringify(data)
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to save settings'));
  }
  const result = await res.json();
  if (result.global) setStorage('immerse_lume_settings_global', result.global);
  if (result.design) setStorage('immerse_lume_settings_design', result.design);
  return result;
}

// ---------------- MEDIA API ----------------
export async function fetchMedia(): Promise<MediaItem[]> {
  const res = await fetch('/api/media', {
    cache: 'no-store',
    headers: getAuthHeaders(false)
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to fetch media library'));
  }
  return await res.json();
}

export async function uploadMedia(
  name: string,
  dataUrl: string,
  folder = 'General',
  type: 'image' | 'video' = 'image'
): Promise<MediaItem> {
  const res = await fetch('/api/media/upload', {
    method: 'POST',
    cache: 'no-store',
    headers: getAuthHeaders(),
    body: JSON.stringify({ name, dataUrl, folder, type })
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to upload media'));
  }
  return await res.json();
}

export async function deleteMedia(id: string): Promise<void> {
  const res = await fetch(`/api/media/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    cache: 'no-store',
    headers: getAuthHeaders(false)
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to delete media'));
  }
}

// ---------------- CONTACT ENQUIRIES ----------------
export async function submitEnquiry(data: { name: string; email: string; phone?: string; subject?: string; message: string }) {
  const res = await fetch('/api/enquiries', {
    method: 'POST',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data)
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(body.error || 'Failed to submit enquiry. Please try again.');
  }
  return body;
}

export async function fetchEnquiries(): Promise<ContactEnquiry[]> {
  const res = await fetch('/api/enquiries', {
    cache: 'no-store',
    headers: getAuthHeaders(false)
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to fetch enquiries'));
  }
  return await res.json();
}

export async function updateEnquiryStatus(id: string, status: 'new' | 'reviewed' | 'archived') {
  const res = await fetch(`/api/enquiries/${encodeURIComponent(id)}/status`, {
    method: 'PUT',
    cache: 'no-store',
    headers: getAuthHeaders(),
    body: JSON.stringify({ status })
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to update enquiry status'));
  }
  return await res.json();
}

// Supabase Status
export async function fetchSupabaseStatus() {
  const res = await fetch('/api/supabase/status', {
    cache: 'no-store',
    headers: getAuthHeaders(false)
  });
  if (!res.ok) {
    throw new Error(await parseErrorResponse(res, 'Failed to fetch database status'));
  }
  return await res.json();
}
