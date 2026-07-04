-- ============================================================================
-- AegisGrid — Security Posture & Compliance Automation
-- PostgreSQL 15+ schema
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";  -- gen_random_uuid()

-- ---------------------------------------------------------------------------
-- Tenancy & identity
-- ---------------------------------------------------------------------------
CREATE TABLE organizations (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT NOT NULL,
    slug            TEXT NOT NULL UNIQUE,              -- used in trust.<slug>.io
    logo_url        TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TYPE user_role AS ENUM ('owner', 'admin', 'compliance_manager', 'auditor', 'viewer');

CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email           CITEXT NOT NULL UNIQUE,
    full_name       TEXT NOT NULL,
    password_hash   TEXT,                              -- null if SSO-only
    role            user_role NOT NULL DEFAULT 'viewer',
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    mfa_enabled     BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_users_org ON users(org_id);

-- ---------------------------------------------------------------------------
-- Frameworks & controls (control -> framework is many-to-many)
-- ---------------------------------------------------------------------------
CREATE TABLE frameworks (
    id              TEXT PRIMARY KEY,                  -- 'soc2', 'iso27001', 'gdpr', 'hipaa'
    name            TEXT NOT NULL,
    description     TEXT,
    version         TEXT
);

CREATE TYPE control_status AS ENUM ('pass', 'warn', 'fail', 'unknown', 'not_applicable');
CREATE TYPE test_type AS ENUM ('automated', 'manual', 'policy');

CREATE TABLE controls (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    code            TEXT NOT NULL,                     -- e.g. 'AC-01'
    name            TEXT NOT NULL,
    description     TEXT,
    category        TEXT NOT NULL,                     -- 'Access Control', 'Infrastructure', ...
    test_type       test_type NOT NULL DEFAULT 'automated',
    source_integration TEXT,                           -- 'aws', 'okta', 'github', 'mdm', 'hris', null=manual
    owner_user_id   UUID REFERENCES users(id) ON DELETE SET NULL,
    current_status  control_status NOT NULL DEFAULT 'unknown',
    last_checked_at TIMESTAMPTZ,
    check_interval_minutes INT NOT NULL DEFAULT 60,
    is_enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    UNIQUE (org_id, code)
);
CREATE INDEX idx_controls_org_status ON controls(org_id, current_status);

CREATE TABLE control_framework_map (
    control_id      UUID NOT NULL REFERENCES controls(id) ON DELETE CASCADE,
    framework_id    TEXT NOT NULL REFERENCES frameworks(id) ON DELETE CASCADE,
    requirement_ref TEXT,                              -- e.g. 'CC6.1' (SOC2) or 'A.9.4.2' (ISO)
    PRIMARY KEY (control_id, framework_id)
);

-- Every execution of a check, with the raw evidence captured
CREATE TABLE test_results (
    id              BIGSERIAL PRIMARY KEY,
    control_id      UUID NOT NULL REFERENCES controls(id) ON DELETE CASCADE,
    status          control_status NOT NULL,
    detail          TEXT,                              -- human-readable finding
    evidence        JSONB,                             -- raw API payload / proof snapshot
    triggered_by    TEXT NOT NULL DEFAULT 'scheduler', -- 'scheduler' | 'manual' | 'webhook'
    executed_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_test_results_control_time ON test_results(control_id, executed_at DESC);

-- Files/screenshots/exports attached as evidence (S3 object keys)
CREATE TABLE evidence_files (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    control_id      UUID REFERENCES controls(id) ON DELETE SET NULL,
    file_name       TEXT NOT NULL,
    storage_key     TEXT NOT NULL,                     -- s3://bucket/key
    content_type    TEXT,
    sha256          TEXT,                              -- integrity for auditors
    uploaded_by     UUID REFERENCES users(id),
    valid_until     DATE,                              -- evidence expiry (e.g. annual pentest)
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Integrations (encrypted credentials — never store plaintext)
-- ---------------------------------------------------------------------------
CREATE TYPE integration_status AS ENUM ('connected', 'disconnected', 'error', 'expired');

CREATE TABLE integrations (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    provider        TEXT NOT NULL,                     -- 'aws', 'okta', 'github', 'kandji', 'hris'
    display_name    TEXT,
    credentials_enc BYTEA,                             -- AES-GCM encrypted via KMS envelope key
    config          JSONB NOT NULL DEFAULT '{}',       -- regions, org names, workspace ids
    status          integration_status NOT NULL DEFAULT 'disconnected',
    last_synced_at  TIMESTAMPTZ,
    last_error      TEXT,
    UNIQUE (org_id, provider)
);

-- ---------------------------------------------------------------------------
-- Risk register
-- ---------------------------------------------------------------------------
CREATE TYPE risk_status AS ENUM ('open', 'mitigating', 'accepted', 'closed');

CREATE TABLE risks (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    title           TEXT NOT NULL,
    description     TEXT,
    likelihood      SMALLINT NOT NULL CHECK (likelihood BETWEEN 1 AND 5),
    impact          SMALLINT NOT NULL CHECK (impact BETWEEN 1 AND 5),
    score           SMALLINT GENERATED ALWAYS AS (likelihood * impact) STORED,
    status          risk_status NOT NULL DEFAULT 'open',
    treatment_plan  TEXT,
    owner_user_id   UUID REFERENCES users(id),
    review_date     DATE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_risks_org_status ON risks(org_id, status);

-- ---------------------------------------------------------------------------
-- Vendor / third-party risk
-- ---------------------------------------------------------------------------
CREATE TYPE vendor_tier AS ENUM ('critical', 'high', 'medium', 'low');
CREATE TYPE vendor_status AS ENUM ('approved', 'review_needed', 'rejected', 'offboarded');

CREATE TABLE vendors (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    service_type    TEXT,
    tier            vendor_tier NOT NULL DEFAULT 'medium',
    is_subprocessor BOOLEAN NOT NULL DEFAULT FALSE,    -- shown on Trust Center if true
    dpa_signed      BOOLEAN NOT NULL DEFAULT FALSE,
    soc2_report_on_file BOOLEAN NOT NULL DEFAULT FALSE,
    next_review_date DATE,
    status          vendor_status NOT NULL DEFAULT 'review_needed',
    notes           TEXT
);

-- ---------------------------------------------------------------------------
-- People compliance (synced from HRIS / MDM / IdP)
-- ---------------------------------------------------------------------------
CREATE TABLE people (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    external_hris_id TEXT,
    full_name       TEXT NOT NULL,
    email           CITEXT NOT NULL,
    role_title      TEXT,
    hired_at        DATE,
    terminated_at   DATE,                              -- offboarding SLA checks use this
    background_check_done BOOLEAN NOT NULL DEFAULT FALSE,
    training_completed_at DATE,                        -- annual security awareness
    device_mdm_enrolled BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_enabled     BOOLEAN NOT NULL DEFAULT FALSE,
    UNIQUE (org_id, email)
);

-- ---------------------------------------------------------------------------
-- Trust Center (public page) + document requests
-- ---------------------------------------------------------------------------
CREATE TABLE trust_center_settings (
    org_id          UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    is_published    BOOLEAN NOT NULL DEFAULT FALSE,
    custom_domain   TEXT,                              -- trust.northwind.io
    show_score      BOOLEAN NOT NULL DEFAULT TRUE,
    show_categories BOOLEAN NOT NULL DEFAULT TRUE,
    contact_email   CITEXT
);

CREATE TABLE trust_documents (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    title           TEXT NOT NULL,                     -- 'SOC 2 Type II report'
    storage_key     TEXT,
    requires_nda    BOOLEAN NOT NULL DEFAULT TRUE,
    is_visible      BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TYPE request_status AS ENUM ('pending', 'nda_sent', 'approved', 'denied');

CREATE TABLE document_requests (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    document_id     UUID NOT NULL REFERENCES trust_documents(id) ON DELETE CASCADE,
    requester_email CITEXT NOT NULL,
    requester_company TEXT,
    status          request_status NOT NULL DEFAULT 'pending',
    nda_signed_at   TIMESTAMPTZ,
    decided_by      UUID REFERENCES users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Audit log (auditors WILL ask for this)
-- ---------------------------------------------------------------------------
CREATE TABLE audit_log (
    id              BIGSERIAL PRIMARY KEY,
    org_id          UUID NOT NULL,
    actor_user_id   UUID,                              -- null for system/scheduler
    action          TEXT NOT NULL,                     -- 'control.retest', 'integration.connect', ...
    entity_type     TEXT,
    entity_id       TEXT,
    metadata        JSONB,
    ip_address      INET,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_audit_org_time ON audit_log(org_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- Seed the frameworks
-- ---------------------------------------------------------------------------
INSERT INTO frameworks (id, name, description, version) VALUES
 ('soc2',     'SOC 2 Type II',      'AICPA Trust Services Criteria',          '2017 TSC'),
 ('iso27001', 'ISO/IEC 27001',      'Information Security Management System', '2022'),
 ('gdpr',     'GDPR',               'EU General Data Protection Regulation',  '2016/679'),
 ('hipaa',    'HIPAA',              'US health data security & privacy rule', '1996');
