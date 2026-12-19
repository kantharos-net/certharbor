-- Frozen snapshot of the schema as it was before any ALTER TABLE migration in
-- InitSchema: only the original CREATE TABLE statements. Do not edit it to
-- follow schema changes; it exists to prove old databases upgrade in place.

CREATE TABLE users (
	id            SERIAL PRIMARY KEY,
	username      VARCHAR(100) UNIQUE NOT NULL,
	password_hash VARCHAR(255) NOT NULL,
	role          VARCHAR(20) DEFAULT 'viewer',
	is_active     BOOLEAN DEFAULT TRUE,
	created_at    TIMESTAMPTZ DEFAULT NOW(),
	last_login    TIMESTAMPTZ,
	last_ip       VARCHAR(45)
);

CREATE TABLE auth_log (
	id         SERIAL PRIMARY KEY,
	username   VARCHAR(100),
	ip         VARCHAR(45),
	success    BOOLEAN,
	reason     TEXT,
	created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE certificates (
	id         SERIAL PRIMARY KEY,
	name       VARCHAR(255) NOT NULL,
	domain     VARCHAR(255) NOT NULL,
	cert_path  TEXT,
	key_path   TEXT,
	issued_at  TIMESTAMPTZ,
	expires_at TIMESTAMPTZ,
	serial     VARCHAR(100) UNIQUE,
	status     VARCHAR(20) DEFAULT 'active',
	key_type   VARCHAR(50),
	created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE cert_history (
	id         SERIAL PRIMARY KEY,
	action     VARCHAR(50) NOT NULL,
	cert_name  VARCHAR(255) NOT NULL,
	domain     VARCHAR(255),
	details    TEXT,
	username   VARCHAR(100),
	role       VARCHAR(20),
	created_at TIMESTAMPTZ DEFAULT NOW()
);

INSERT INTO users (username, password_hash, role) VALUES
	('legacy-admin', 'pbkdf2:legacy-local-hash', 'admin'),
	('sso-user', 'oidc:jumpcloud', 'viewer');

INSERT INTO certificates (name, domain, serial, status) VALUES
	('legacy-cert', 'legacy.example.com', 'SN-LEGACY-1', 'active');
