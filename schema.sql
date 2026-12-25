-- Users table
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  is_verified INTEGER DEFAULT 0,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Email OTP verification table
CREATE TABLE IF NOT EXISTS otps (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL,
  code TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used INTEGER DEFAULT 0
);

-- Sessions table (HttpOnly cookies ke liye)
CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id INTEGER,
  is_admin INTEGER DEFAULT 0,
  expires_at INTEGER NOT NULL
);

-- Products table (Order aane par Qikink se print hone wale simple designs)
CREATE TABLE IF NOT EXISTS products (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  price INTEGER NOT NULL,
  fabric TEXT NOT NULL,
  image_url TEXT NOT NULL,
  in_stock INTEGER DEFAULT 1
);

-- Orders table
CREATE TABLE IF NOT EXISTS orders (
  order_id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  customer_name TEXT NOT NULL,
  phone TEXT NOT NULL,
  address TEXT NOT NULL,
  product_name TEXT NOT NULL,
  size TEXT NOT NULL,
  amount INTEGER NOT NULL,
  utr_number TEXT NOT NULL,
  screenshot_key TEXT,
  status TEXT DEFAULT 'Pending Verification',
  tracking_link TEXT DEFAULT '',
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Security Audit Log (Admin panel ke liye)
CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event TEXT NOT NULL,
  ip TEXT,
  details TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Rate Limiting (Brute-force protection)
CREATE TABLE IF NOT EXISTS rate_limits (
  ip_key TEXT PRIMARY KEY,
  count INTEGER DEFAULT 1,
  reset_at INTEGER NOT NULL
);

-- Starter easy-to-print products
INSERT OR IGNORE INTO products (id, name, category, price, fabric, image_url) VALUES
(1, 'No Days Off Tee', 'Regular Tees', 499, '100% Cotton • Regular Fit', '/images/no-days-off.png'),
(2, 'Cyber Wolf Gaming Tee', 'Gaming', 649, '100% Cotton • DTF Print', '/images/cyber-wolf.png'),
(3, 'JDM Night Drift Tee', 'Anime & Auto', 749, 'Heavyweight Cotton', '/images/jdm-drift.png'),
(4, 'Red Moon Samurai Oversized', 'Oversized', 899, '240 GSM Oversized Cotton', '/images/samurai.png'),
(5, 'Prime Minimalist Hoodie', 'Hoodies', 1199, '320 GSM Fleece Hoodie', '/images/prime-hoodie.png');
