// Small local server for Tray, added to Vite as middleware.
// It gives the student app and the canteen board one shared state, saved to .data/tray-state.json,
// it signs customers in to the student app and vendors in to the management dashboard, and it
// can take Razorpay payments when API keys are set in the environment. Static hosts do not run
// this file. The app then falls back to localStorage only.

import { createHmac, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CANTEEN_LIST, createFreshStore } from '../src/data.js';
import { applyKitchenStatuses, upsertKitchenOrder } from '../src/lib/customerData.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const STATE_DIR = path.join(ROOT, '.data');
const STATE_FILE = path.join(STATE_DIR, 'tray-state.json');
const AUTH_FILE = path.join(STATE_DIR, 'vendor-auth.json');
const CUSTOMER_AUTH_FILE = path.join(STATE_DIR, 'customer-auth.json');
const MAX_BODY_BYTES = 2_000_000;
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
// Demo passwords for the seeded vendor and customer accounts. Replace these before any real use.
export const DEMO_VENDOR_PASSWORD = 'tray1234';
export const DEMO_CUSTOMER_PASSWORD = 'tray1234';
export const DEMO_CUSTOMERS = [
  { customerId: 'aarav-sharma', name: 'Aarav Sharma', email: 'aarav.sharma@campus.edu' },
  { customerId: 'priya-nair', name: 'Priya Nair', email: 'priya.nair@campus.edu' },
];
// First demo customer. Kept as a named export for tests and older imports.
export const DEMO_CUSTOMER = DEMO_CUSTOMERS[0];

function sendJson(res, status, payload) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(payload));
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error('Request body is too large.'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        resolve(parsed && typeof parsed === 'object' ? parsed : {});
      } catch {
        reject(new Error('Request body is not valid JSON.'));
      }
    });
    req.on('error', reject);
  });
}

export function verifyRazorpaySignature({ orderId, paymentId, signature, keySecret }) {
  if (!orderId || !paymentId || !signature || !keySecret) return false;
  const expected = createHmac('sha256', keySecret).update(`${orderId}|${paymentId}`).digest('hex');
  const given = String(signature);
  if (given.length !== expected.length) return false;
  try {
    return timingSafeEqual(Buffer.from(expected), Buffer.from(given));
  } catch {
    return false;
  }
}

export function razorpayKeysFromEnv(env = process.env) {
  return {
    keyId: env.RAZORPAY_KEY_ID || '',
    keySecret: env.RAZORPAY_KEY_SECRET || '',
  };
}

export function hashPassword(password, salt = randomBytes(16).toString('hex')) {
  const secret = String(password ?? '');
  return { salt, hash: scryptSync(secret, salt, 64).toString('hex') };
}

export function verifyPassword(password, salt, expectedHash) {
  if (!password || !salt || !expectedHash) return false;
  let actual;
  try {
    actual = scryptSync(String(password), String(salt), 64);
  } catch {
    return false;
  }
  const expected = Buffer.from(String(expectedHash), 'hex');
  if (expected.length !== actual.length) return false;
  try {
    return timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

// One demo vendor account per canteen. The vendor ID is the canteen slug, e.g. "dosa-junction".
export function buildVendorAccounts(password = DEMO_VENDOR_PASSWORD) {
  return CANTEEN_LIST.map((canteen) => {
    const { salt, hash } = hashPassword(password);
    return {
      vendorId: canteen.id,
      canteenId: canteen.id,
      name: canteen.name,
      salt,
      passwordHash: hash,
    };
  });
}

// Demo customer accounts for the student app. Each account has its own data.
export function buildCustomerAccounts(password = DEMO_CUSTOMER_PASSWORD) {
  return DEMO_CUSTOMERS.map((customer) => {
    const { salt, hash } = hashPassword(password);
    return { ...customer, salt, passwordHash: hash };
  });
}

const MIN_PASSWORD_LENGTH = 8;

function isValidCustomerEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email || '').trim());
}

/** Check the details for a new customer account. Returns an error message, or an empty string. */
export function validateCustomerSignup({ name, email, password } = {}) {
  const cleanName = String(name || '').trim();
  if (cleanName.length < 2) return 'Add your name.';
  if (cleanName.length > 60) return 'Use a shorter name.';
  if (!isValidCustomerEmail(email)) return 'Enter a valid email.';
  const secret = String(password || '');
  if (secret.length < MIN_PASSWORD_LENGTH) {
    return `Use at least ${MIN_PASSWORD_LENGTH} characters for your password.`;
  }
  if (secret.length > 200) return 'Use a shorter password.';
  return '';
}

/** Check the details for a password change. Returns an error message, or an empty string. */
export function validatePasswordChange(currentPassword, newPassword) {
  if (!String(currentPassword || '')) return 'Enter your current password.';
  const next = String(newPassword || '');
  if (next.length < MIN_PASSWORD_LENGTH) {
    return `Use at least ${MIN_PASSWORD_LENGTH} characters for your new password.`;
  }
  if (next.length > 200) return 'Use a shorter password.';
  if (next === String(currentPassword)) {
    return 'Pick a new password that is different from your current one.';
  }
  return '';
}

/** Make a short, readable customer ID from a name (or email), unique among the taken IDs. */
export function makeCustomerId(name, email, takenIds = []) {
  const taken = new Set(takenIds.map((id) => String(id).toLowerCase()));
  const slugify = (text) =>
    String(text || '')
      .normalize('NFKD')
      .replace(/[^A-Za-z0-9\s-]/g, '')
      .trim()
      .toLowerCase()
      .replace(/[\s-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 24)
      .replace(/-+$/g, '');
  const base = slugify(name) || slugify(String(email || '').split('@')[0]) || 'student';
  let candidate = base;
  let counter = 2;
  while (taken.has(candidate)) {
    candidate = `${base}-${counter}`;
    counter += 1;
  }
  return candidate;
}

function publicVendor(account) {
  return { vendorId: account.vendorId, canteenId: account.canteenId, name: account.name };
}

function publicCustomer(account) {
  return { customerId: account.customerId, name: account.name, email: account.email };
}

function emptyDoc() {
  return {
    version: 0,
    updatedAt: null,
    clientId: null,
    kitchen: { kitchenOrders: [], availability: {} },
    customers: {},
  };
}

function freshCustomerState(account) {
  const base = createFreshStore();
  return {
    user: { ...base.user, name: account.name, email: account.email },
    points: base.points,
    cart: null,
    vegOnly: false,
    orders: [],
  };
}

function cleanCart(cart) {
  if (!cart || typeof cart !== 'object' || !cart.canteenId || !Array.isArray(cart.items)) {
    return null;
  }
  const items = cart.items
    .filter((line) => line && typeof line.id === 'string' && Number(line.qty) > 0)
    .map((line) => ({ id: line.id, qty: Math.max(1, Math.trunc(Number(line.qty) || 1)) }));
  return items.length > 0 ? { canteenId: String(cart.canteenId), items } : null;
}

function sanitizeCustomerState(input, customerId, fallback) {
  const base = fallback || createFreshStore();
  const user =
    input && typeof input.user === 'object' && input.user
      ? { ...base.user, ...input.user }
      : { ...base.user };
  return {
    user,
    points: Number.isFinite(Number(input?.points))
      ? Math.max(0, Math.trunc(Number(input.points)))
      : base.points,
    cart: cleanCart(input?.cart),
    vegOnly: Boolean(input?.vegOnly),
    orders: Array.isArray(input?.orders)
      ? input.orders
          .filter((order) => order && typeof order === 'object' && typeof order.id === 'string')
          .map((order) => ({ ...order, customerId }))
      : [],
  };
}

function cleanKitchen(input) {
  const kitchen = input && typeof input === 'object' ? input : {};
  return {
    kitchenOrders: Array.isArray(kitchen.kitchenOrders)
      ? kitchen.kitchenOrders.filter(
          (order) => order && typeof order === 'object' && typeof order.id === 'string',
        )
      : [],
    availability:
      kitchen.availability &&
      typeof kitchen.availability === 'object' &&
      !Array.isArray(kitchen.availability)
        ? kitchen.availability
        : {},
  };
}

function bearerToken(req) {
  const header = req.headers?.authorization || '';
  const match = /^Bearer\s+(.+)$/i.exec(header);
  return match ? match[1].trim() : '';
}

export default function trayServer() {
  let doc = emptyDoc();
  let loaded = false;
  let saveTimer = null;
  const streams = new Set();
  let vendorAccounts = [];
  let authLoading = null;
  const sessions = new Map();
  let customerAccounts = [];
  let customerAuthLoading = null;
  const customerSessions = new Map();
  let accountsSaveQueue = Promise.resolve();

  async function ensureLoaded() {
    if (loaded) return;
    loaded = true;
    let parsed = null;
    try {
      parsed = JSON.parse(await readFile(STATE_FILE, 'utf8'));
    } catch {
      // First run, or the file is not there yet.
    }

    if (parsed && typeof parsed === 'object' && parsed.state) {
      // Older files kept one shared store for everything. Split it into the kitchen
      // and the first demo customer's own data.
      const old = parsed.state;
      const firstId = DEMO_CUSTOMER.customerId;
      const firstCustomer = sanitizeCustomerState(old, firstId, freshCustomerState(DEMO_CUSTOMER));
      let kitchenOrders = cleanKitchen(old).kitchenOrders;
      for (const order of firstCustomer.orders) {
        kitchenOrders = upsertKitchenOrder(kitchenOrders, order);
      }
      doc = {
        version: Number(parsed.version) || 0,
        updatedAt: parsed.updatedAt || null,
        clientId: parsed.clientId || null,
        kitchen: { ...cleanKitchen(old), kitchenOrders },
        customers: { [firstId]: firstCustomer },
      };
    } else if (parsed && typeof parsed === 'object' && parsed.kitchen) {
      doc = {
        version: Number(parsed.version) || 0,
        updatedAt: parsed.updatedAt || null,
        clientId: parsed.clientId || null,
        kitchen: cleanKitchen(parsed.kitchen),
        customers:
          parsed.customers && typeof parsed.customers === 'object' && !Array.isArray(parsed.customers)
            ? parsed.customers
            : {},
      };
      for (const [customerId, customer] of Object.entries(doc.customers)) {
        if (!customer || !Array.isArray(customer.orders)) continue;
        customer.orders = applyKitchenStatuses(customer.orders, doc.kitchen.kitchenOrders);
        for (const order of customer.orders) {
          doc.kitchen.kitchenOrders = upsertKitchenOrder(doc.kitchen.kitchenOrders, order);
        }
        doc.customers[customerId] = customer;
      }
    } else {
      // First run. Start with the sample kitchen orders so the board feels live.
      doc = emptyDoc();
      doc.kitchen = { kitchenOrders: createFreshStore().kitchenOrders, availability: {} };
    }
  }

  function persist() {
    clearTimeout(saveTimer);
    saveTimer = setTimeout(async () => {
      try {
        await mkdir(STATE_DIR, { recursive: true });
        const temp = `${STATE_FILE}.${process.pid}.tmp`;
        await writeFile(temp, JSON.stringify(doc), 'utf8');
        await rename(temp, STATE_FILE);
      } catch {
        // Keep the state in memory if the disk write fails.
      }
    }, 250);
    saveTimer.unref?.();
  }

  function customerRecord(customerId, account) {
    if (!doc.customers[customerId]) {
      doc.customers[customerId] = freshCustomerState(account);
    }
    return doc.customers[customerId];
  }

  function customerView(customerId, account) {
    const customer = customerRecord(customerId, account);
    // The kitchen board owns the status of every order it knows about.
    customer.orders = applyKitchenStatuses(customer.orders, doc.kitchen.kitchenOrders);
    return customer;
  }

  function kitchenView() {
    return {
      kitchenOrders: doc.kitchen.kitchenOrders,
      availability: doc.kitchen.availability,
    };
  }

  function broadcast(clientId) {
    for (const stream of streams) {
      try {
        const base = {
          version: doc.version,
          updatedAt: doc.updatedAt,
          clientId: clientId || null,
        };
        const payload =
          stream.role === 'customer'
            ? {
                ...base,
                customer: customerView(stream.customerId, stream.account),
                kitchen: kitchenView(),
              }
            : { ...base, kitchen: kitchenView() };
        stream.res.write(`event: state\ndata: ${JSON.stringify(payload)}\n\n`);
      } catch {
        streams.delete(stream);
      }
    }
  }

  async function handleSync(req, res, pathname) {
    await ensureLoaded();

    // ---- Customer data: private to the signed-in customer ----
    if (pathname === '/api/sync/customer') {
      await ensureCustomerAuthLoaded();
      const session = customerSession(req);
      if (!session) {
        sendJson(res, 401, { error: 'Sign in to view this data.' });
        return true;
      }
      const { customerId } = session.account;

      if (req.method === 'GET') {
        const customer = customerView(customerId, session.account);
        sendJson(res, 200, {
          version: doc.version,
          updatedAt: doc.updatedAt,
          customer,
          kitchen: kitchenView(),
        });
        return true;
      }

      if (req.method === 'POST') {
        const body = await readJson(req);
        if (!body.customer || typeof body.customer !== 'object' || Array.isArray(body.customer)) {
          sendJson(res, 400, { error: 'Missing customer data.' });
          return true;
        }
        const existing = doc.customers[customerId];
        const fallback = existing || freshCustomerState(session.account);
        const customer = sanitizeCustomerState(body.customer, customerId, fallback);

        // Orders placed by this customer go to the shared kitchen board.
        // Never merge an order that belongs to another customer or to the demo kitchen.
        let kitchenOrders = doc.kitchen.kitchenOrders;
        const allowedOrders = [];
        for (const order of customer.orders) {
          const existingOrder = kitchenOrders.find((item) => item.id === order.id);
          if (existingOrder && existingOrder.customerId !== customerId) continue;
          allowedOrders.push(order);
          kitchenOrders = upsertKitchenOrder(kitchenOrders, order);
        }
        doc.kitchen.kitchenOrders = kitchenOrders;
        customer.orders = applyKitchenStatuses(allowedOrders, kitchenOrders);
        doc.customers[customerId] = customer;

        doc.version += 1;
        doc.updatedAt = new Date().toISOString();
        const clientId = typeof body.clientId === 'string' ? body.clientId : null;
        persist();
        broadcast(clientId);
        sendJson(res, 200, {
          version: doc.version,
          updatedAt: doc.updatedAt,
          customer,
          kitchen: kitchenView(),
        });
        return true;
      }
    }

    // ---- Kitchen data: the shared order board and menu availability ----
    if (pathname === '/api/sync/kitchen') {
      await ensureAuthLoaded();
      await ensureCustomerAuthLoaded();
      const session = vendorSession(req);
      if (!session) {
        sendJson(res, 401, { error: 'Vendor sign in is needed for the kitchen board.' });
        return true;
      }

      if (req.method === 'GET') {
        sendJson(res, 200, {
          version: doc.version,
          updatedAt: doc.updatedAt,
          kitchen: kitchenView(),
        });
        return true;
      }

      if (req.method === 'POST') {
        const body = await readJson(req);
        const clientId = typeof body.clientId === 'string' ? body.clientId : null;
        if (body.kitchen && typeof body.kitchen === 'object') {
          const incoming = cleanKitchen(body.kitchen);
          let kitchenOrders = doc.kitchen.kitchenOrders;
          for (const order of incoming.kitchenOrders) {
            kitchenOrders = upsertKitchenOrder(kitchenOrders, order);
          }
          doc.kitchen.kitchenOrders = kitchenOrders;
          doc.kitchen.availability = incoming.availability;
        } else {
          if (Array.isArray(body.kitchenOrders)) {
            let kitchenOrders = doc.kitchen.kitchenOrders;
            for (const order of body.kitchenOrders) {
              kitchenOrders = upsertKitchenOrder(kitchenOrders, order);
            }
            doc.kitchen.kitchenOrders = kitchenOrders;
          }
          if (
            body.availability &&
            typeof body.availability === 'object' &&
            !Array.isArray(body.availability)
          ) {
            doc.kitchen.availability = body.availability;
          }
        }

        // A status change on the kitchen board shows up in the customer's own order list.
        for (const [customerId, record] of Object.entries(doc.customers)) {
          if (!record || !Array.isArray(record.orders)) continue;
          record.orders = applyKitchenStatuses(record.orders, doc.kitchen.kitchenOrders);
          doc.customers[customerId] = record;
        }

        doc.version += 1;
        doc.updatedAt = new Date().toISOString();
        persist();
        broadcast(clientId);
        sendJson(res, 200, {
          version: doc.version,
          updatedAt: doc.updatedAt,
          kitchen: kitchenView(),
        });
        return true;
      }
    }

    // ---- Server-sent events: each stream gets the data for its own role ----
    if (req.method === 'GET' && pathname === '/api/sync/events') {
      await ensureAuthLoaded();
      await ensureCustomerAuthLoaded();
      const url = new URL(req.url || '/', 'http://tray.local');
      const token = url.searchParams.get('token') || bearerToken(req);
      let streamInfo = null;

      const vendorFound = token ? sessions.get(token) : null;
      if (vendorFound && vendorFound.expiresAt > Date.now()) {
        streamInfo = { role: 'vendor' };
      } else {
        const found = token ? customerSessions.get(token) : null;
        if (found && found.expiresAt > Date.now()) {
          const account = customerAccounts.find((item) => item.customerId === found.customerId);
          if (account) {
            streamInfo = { role: 'customer', customerId: account.customerId, account, token };
          }
        }
      }

      if (!streamInfo) {
        sendJson(res, 401, { error: 'Sign in to continue.' });
        return true;
      }

      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      });
      res.write('retry: 3000\n\n');
      const stream = { ...streamInfo, res };
      streams.add(stream);
      const heartbeat = setInterval(() => {
        try {
          res.write(': ping\n\n');
        } catch {
          streams.delete(stream);
        }
      }, 25000);
      heartbeat.unref?.();
      req.on('close', () => {
        clearInterval(heartbeat);
        streams.delete(stream);
      });
      return true;
    }

    return false;
  }

  async function readAccountsFile(file) {
    try {
      const raw = await readFile(file, 'utf8');
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed?.accounts) ? parsed.accounts : [];
    } catch {
      // First run, or the file is not there yet. Demo accounts are created by the caller.
      return [];
    }
  }

  async function writeAccountsFile(file, accounts) {
    try {
      await mkdir(STATE_DIR, { recursive: true });
      const temp = `${file}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
      await writeFile(temp, JSON.stringify({ accounts }), 'utf8');
      await rename(temp, file);
    } catch {
      // Keep the accounts in memory if the disk write fails.
    }
  }

  // Save one accounts file at a time so two quick changes cannot overwrite each other.
  function saveAccountsFile(file, accounts) {
    accountsSaveQueue = accountsSaveQueue.then(() => writeAccountsFile(file, accounts));
    return accountsSaveQueue;
  }

  async function loadVendorAuth() {
    vendorAccounts = (await readAccountsFile(AUTH_FILE)).filter(
      (account) =>
        account &&
        typeof account.vendorId === 'string' &&
        typeof account.canteenId === 'string' &&
        typeof account.name === 'string' &&
        account.salt &&
        account.passwordHash,
    );
    const known = new Set(vendorAccounts.map((account) => account.vendorId));
    const missing = buildVendorAccounts().filter((account) => !known.has(account.vendorId));
    if (missing.length > 0) {
      vendorAccounts = [...vendorAccounts, ...missing];
      await saveAccountsFile(AUTH_FILE, vendorAccounts);
    }
  }

  async function loadCustomerAuth() {
    customerAccounts = (await readAccountsFile(CUSTOMER_AUTH_FILE)).filter(
      (account) =>
        account &&
        typeof account.customerId === 'string' &&
        typeof account.name === 'string' &&
        typeof account.email === 'string' &&
        account.salt &&
        account.passwordHash,
    );
    const known = new Set(customerAccounts.map((account) => account.email.toLowerCase()));
    const missing = buildCustomerAccounts().filter(
      (account) => !known.has(account.email.toLowerCase()),
    );
    if (missing.length > 0) {
      customerAccounts = [...customerAccounts, ...missing];
      await saveAccountsFile(CUSTOMER_AUTH_FILE, customerAccounts);
    }
  }

  function ensureAuthLoaded() {
    if (!authLoading) authLoading = loadVendorAuth();
    return authLoading;
  }

  function ensureCustomerAuthLoaded() {
    if (!customerAuthLoading) customerAuthLoading = loadCustomerAuth();
    return customerAuthLoading;
  }

  function pruneSessions(map) {
    const now = Date.now();
    for (const [token, item] of map) {
      if (!item || item.expiresAt <= now) map.delete(token);
    }
  }

  function vendorSession(req) {
    const token = bearerToken(req);
    if (!token) return null;
    const found = sessions.get(token);
    if (!found) return null;
    if (found.expiresAt <= Date.now()) {
      sessions.delete(token);
      return null;
    }
    const account = vendorAccounts.find((item) => item.vendorId === found.vendorId);
    if (!account) return null;
    return { token, account };
  }

  function customerSession(req) {
    const token = bearerToken(req);
    if (!token) return null;
    const found = customerSessions.get(token);
    if (!found) return null;
    if (found.expiresAt <= Date.now()) {
      customerSessions.delete(token);
      return null;
    }
    const account = customerAccounts.find((item) => item.customerId === found.customerId);
    if (!account) return null;
    return { token, account };
  }

  function startCustomerSession(customerId) {
    pruneSessions(customerSessions);
    const token = randomBytes(32).toString('hex');
    const expiresAt = Date.now() + SESSION_TTL_MS;
    customerSessions.set(token, { customerId, expiresAt });
    return { token, expiresAt };
  }

  async function handleVendor(req, res, pathname) {
    if (req.method === 'POST' && pathname === '/api/vendor/login') {
      await ensureAuthLoaded();
      const body = await readJson(req);
      const vendorId = String(body.vendorId || '').trim().toLowerCase();
      const password = String(body.password || '');
      const account = vendorAccounts.find((item) => item.vendorId === vendorId);
      const valid = Boolean(account) && verifyPassword(password, account.salt, account.passwordHash);
      if (!valid) {
        // A short delay makes repeated guessing slower.
        await new Promise((resolve) => setTimeout(resolve, 250));
        sendJson(res, 401, { error: 'Vendor ID or password is wrong.' });
        return true;
      }
      pruneSessions(sessions);
      const token = randomBytes(32).toString('hex');
      const expiresAt = Date.now() + SESSION_TTL_MS;
      sessions.set(token, { vendorId: account.vendorId, expiresAt });
      sendJson(res, 200, { token, expiresAt, vendor: publicVendor(account) });
      return true;
    }

    if (pathname === '/api/vendor/me' || pathname === '/api/vendor/logout') {
      await ensureAuthLoaded();
      const session = vendorSession(req);

      if (req.method === 'POST' && pathname === '/api/vendor/logout') {
        if (session) sessions.delete(session.token);
        sendJson(res, 200, { ok: true });
        return true;
      }

      if (req.method === 'GET' && pathname === '/api/vendor/me') {
        if (!session) {
          sendJson(res, 401, { error: 'Sign in to continue.' });
          return true;
        }
        sendJson(res, 200, { vendor: publicVendor(session.account) });
        return true;
      }
    }

    return false;
  }

  async function handleCustomer(req, res, pathname) {
    if (req.method === 'POST' && pathname === '/api/customer/signup') {
      await ensureCustomerAuthLoaded();
      await ensureLoaded();
      const body = await readJson(req);
      const name = String(body.name || '').trim().replace(/\s+/g, ' ');
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      const problem = validateCustomerSignup({ name, email, password });
      if (problem) {
        sendJson(res, 400, { error: problem });
        return true;
      }
      if (customerAccounts.some((item) => item.email.toLowerCase() === email)) {
        sendJson(res, 409, { error: 'An account with this email already exists. Sign in instead.' });
        return true;
      }
      const takenIds = [
        ...customerAccounts.map((item) => item.customerId),
        ...Object.keys(doc.customers || {}),
      ];
      const customerId = makeCustomerId(name, email, takenIds);
      const { salt, hash } = hashPassword(password);
      const account = { customerId, name, email, salt, passwordHash: hash };
      customerAccounts = [...customerAccounts, account];
      await saveAccountsFile(CUSTOMER_AUTH_FILE, customerAccounts);
      const { token, expiresAt } = startCustomerSession(customerId);
      sendJson(res, 201, { token, expiresAt, customer: publicCustomer(account) });
      return true;
    }

    if (req.method === 'POST' && pathname === '/api/customer/password') {
      await ensureCustomerAuthLoaded();
      const session = customerSession(req);
      if (!session) {
        sendJson(res, 401, { error: 'Sign in to continue.' });
        return true;
      }
      const body = await readJson(req);
      const currentPassword = String(body.currentPassword || '');
      const newPassword = String(body.newPassword || '');
      const problem = validatePasswordChange(currentPassword, newPassword);
      if (problem) {
        sendJson(res, 400, { error: problem });
        return true;
      }
      if (!verifyPassword(currentPassword, session.account.salt, session.account.passwordHash)) {
        await new Promise((resolve) => setTimeout(resolve, 250));
        sendJson(res, 400, { error: 'Current password is wrong.' });
        return true;
      }
      const { salt, hash } = hashPassword(newPassword);
      session.account.salt = salt;
      session.account.passwordHash = hash;
      // Keep this session and end the other sessions for this account.
      for (const [token, item] of customerSessions) {
        if (item.customerId === session.account.customerId && token !== session.token) {
          customerSessions.delete(token);
        }
      }
      // Also close live updates for the ended sessions.
      for (const stream of streams) {
        if (
          stream.role === 'customer' &&
          stream.customerId === session.account.customerId &&
          stream.token !== session.token
        ) {
          streams.delete(stream);
          try {
            stream.res.end();
          } catch {
            // The stream is already closed.
          }
        }
      }
      await saveAccountsFile(CUSTOMER_AUTH_FILE, customerAccounts);
      sendJson(res, 200, { ok: true });
      return true;
    }

    if (req.method === 'POST' && pathname === '/api/customer/delete') {
      await ensureCustomerAuthLoaded();
      await ensureLoaded();
      const session = customerSession(req);
      if (!session) {
        sendJson(res, 401, { error: 'Sign in to continue.' });
        return true;
      }
      const { customerId, email } = session.account;

      // Remove the account and sign out every session and live update stream.
      customerAccounts = customerAccounts.filter((item) => item.customerId !== customerId);
      // Demo accounts are shared demo logins. Put a fresh one back so the demo stays available.
      const demoSeed = buildCustomerAccounts().find(
        (item) => item.email.toLowerCase() === email.toLowerCase(),
      );
      if (demoSeed) customerAccounts = [...customerAccounts, demoSeed];
      for (const [token, item] of customerSessions) {
        if (item.customerId === customerId) customerSessions.delete(token);
      }
      for (const stream of streams) {
        if (stream.role === 'customer' && stream.customerId === customerId) {
          streams.delete(stream);
          try {
            stream.res.end();
          } catch {
            // The stream is already closed.
          }
        }
      }

      // Remove this customer's saved data and their orders on the shared kitchen board.
      delete doc.customers[customerId];
      const kitchenBefore = doc.kitchen.kitchenOrders.length;
      doc.kitchen.kitchenOrders = doc.kitchen.kitchenOrders.filter(
        (order) => order.customerId !== customerId,
      );
      const kitchenChanged = doc.kitchen.kitchenOrders.length !== kitchenBefore;
      if (kitchenChanged) {
        doc.version += 1;
        doc.updatedAt = new Date().toISOString();
      }
      await saveAccountsFile(CUSTOMER_AUTH_FILE, customerAccounts);
      persist();
      if (kitchenChanged) broadcast();
      sendJson(res, 200, { ok: true });
      return true;
    }

    if (req.method === 'POST' && pathname === '/api/customer/login') {
      await ensureCustomerAuthLoaded();
      const body = await readJson(req);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      const account = customerAccounts.find((item) => item.email.toLowerCase() === email);
      const valid = Boolean(account) && verifyPassword(password, account.salt, account.passwordHash);
      if (!valid) {
        // A short delay makes repeated guessing slower.
        await new Promise((resolve) => setTimeout(resolve, 250));
        sendJson(res, 401, { error: 'Email or password is wrong.' });
        return true;
      }
      const { token, expiresAt } = startCustomerSession(account.customerId);
      sendJson(res, 200, { token, expiresAt, customer: publicCustomer(account) });
      return true;
    }

    if (pathname === '/api/customer/me' || pathname === '/api/customer/logout') {
      await ensureCustomerAuthLoaded();
      const session = customerSession(req);

      if (req.method === 'POST' && pathname === '/api/customer/logout') {
        if (session) customerSessions.delete(session.token);
        sendJson(res, 200, { ok: true });
        return true;
      }

      if (req.method === 'GET' && pathname === '/api/customer/me') {
        if (!session) {
          sendJson(res, 401, { error: 'Sign in to continue.' });
          return true;
        }
        sendJson(res, 200, { customer: publicCustomer(session.account) });
        return true;
      }
    }

    return false;
  }

  async function handlePayments(req, res, pathname) {
    const { keyId, keySecret } = razorpayKeysFromEnv();
    const enabled = Boolean(keyId && keySecret);

    if (req.method === 'GET' && pathname === '/api/payments/config') {
      sendJson(res, 200, { enabled, keyId: enabled ? keyId : null });
      return true;
    }

    if (req.method === 'POST' && pathname === '/api/payments/order') {
      if (!enabled) {
        sendJson(res, 503, {
          error: 'Online payments are not set up on this server. Add Razorpay keys to enable them.',
        });
        return true;
      }
      const body = await readJson(req);
      const amount = Math.round(Number(body.amount) || 0);
      if (amount < 1 || amount > 100000) {
        sendJson(res, 400, { error: 'Enter a valid amount.' });
        return true;
      }
      const receipt =
        typeof body.receipt === 'string' && body.receipt.trim()
          ? body.receipt.trim().slice(0, 40)
          : `tray_${Date.now()}`;
      let response;
      try {
        response = await fetch('https://api.razorpay.com/v1/orders', {
          method: 'POST',
          headers: {
            Authorization: `Basic ${Buffer.from(`${keyId}:${keySecret}`).toString('base64')}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ amount: amount * 100, currency: 'INR', receipt }),
        });
      } catch {
        sendJson(res, 502, { error: 'Could not reach Razorpay. Check your connection and try again.' });
        return true;
      }
      const data = await response.json().catch(() => ({}));
      if (!response.ok || !data.id) {
        sendJson(res, 502, {
          error: data?.error?.description || 'Razorpay could not create the payment order.',
        });
        return true;
      }
      sendJson(res, 200, {
        orderId: data.id,
        amount: data.amount,
        currency: data.currency || 'INR',
        keyId,
      });
      return true;
    }

    if (req.method === 'POST' && pathname === '/api/payments/verify') {
      if (!enabled) {
        sendJson(res, 503, { verified: false, error: 'Online payments are not set up on this server.' });
        return true;
      }
      const body = await readJson(req);
      const verified = verifyRazorpaySignature({
        orderId: body.razorpay_order_id,
        paymentId: body.razorpay_payment_id,
        signature: body.razorpay_signature,
        keySecret,
      });
      if (!verified) {
        sendJson(res, 400, {
          verified: false,
          error: 'Payment signature did not match. No order was placed.',
        });
        return true;
      }
      sendJson(res, 200, {
        verified: true,
        paymentId: body.razorpay_payment_id,
        orderId: body.razorpay_order_id,
      });
      return true;
    }

    return false;
  }

  function attach(middlewares) {
    middlewares.use((req, res, next) => {
      const pathname = (req.url || '').split('?')[0];
      if (!pathname.startsWith('/api/')) {
        next();
        return;
      }
      (async () => {
        try {
          if (pathname.startsWith('/api/sync/') && (await handleSync(req, res, pathname))) return;
          if (pathname.startsWith('/api/vendor/') && (await handleVendor(req, res, pathname))) return;
          if (pathname.startsWith('/api/customer/') && (await handleCustomer(req, res, pathname))) return;
          if (pathname.startsWith('/api/payments/') && (await handlePayments(req, res, pathname))) {
            return;
          }
          sendJson(res, 404, { error: 'Not found' });
        } catch (error) {
          if (!res.headersSent) {
            sendJson(res, 500, { error: error?.message || 'Server error' });
          } else {
            res.end();
          }
        }
      })();
    });
  }

  return {
    name: 'tray-local-server',
    configureServer(server) {
      attach(server.middlewares);
    },
    configurePreviewServer(server) {
      attach(server.middlewares);
    },
  };
}
