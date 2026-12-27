-- Hydronet SCADA database schema (MySQL/MariaDB)
-- Run by init_db.py

-- Drop in reverse order so re-running is clean
DROP TABLE IF EXISTS readings;
DROP TABLE IF EXISTS valves;
DROP TABLE IF EXISTS pumps;
DROP TABLE IF EXISTS reservoirs;
DROP TABLE IF EXISTS attack_logs;
DROP TABLE IF EXISTS reports;
DROP TABLE IF EXISTS operators;

---------------------------------------------------------------------------
-- operators: login + password reset  (used by 1.1 and login)
-- the last 4 columns are not used in the vulnruble version, they are part of the patched version
---------------------------------------------------------------------------
CREATE TABLE operators (
    id                    INT AUTO_INCREMENT PRIMARY KEY,
    username              VARCHAR(64)  NOT NULL UNIQUE,
    email                 VARCHAR(128),
    password_hash         VARCHAR(255) NOT NULL,
    role                  VARCHAR(32)  NOT NULL DEFAULT 'operator',
    reset_code            VARCHAR(64),
    reset_code_expiry     DATETIME,
    failed_reset_attempts INT          NOT NULL DEFAULT 0,
    lock_until            DATETIME
);

-----------------------------------------------------------------------------
-- reports:  the surface for SQL injection (1.2)
-- the text columns are made to be searchable by keyword
-----------------------------------------------------------------------------
CREATE TABLE reports (
    id       INT AUTO_INCREMENT PRIMARY KEY,
    title    VARCHAR(200),
    period   VARCHAR(32),
    region   VARCHAR(64),
    summary  TEXT
);

-----------------------------------------------------------------------------
-- attack_logs: to log all attacks, every member logs their attacks here
-- the logging is donethrough log_event() function in logging_util.py
-- the monitoring dashboard reads and classifies on `attack_type`
-----------------------------------------------------------------------------
CREATE TABLE attack_logs (
    id          BIGINT AUTO_INCREMENT PRIMARY KEY,
    ts          DATETIME     NOT NULL,
    source_ip   VARCHAR(64),
    endpoint    VARCHAR(255),
    http_method VARCHAR(10),
    params      TEXT,
    operator    VARCHAR(64),
    attack_type VARCHAR(32)  NOT NULL DEFAULT 'none',  -- sqli|ssrf|bruteforce|xxe|traversal|modbus_write|none
    severity    VARCHAR(16)  NOT NULL DEFAULT 'low',   -- low|medium|high|critical
    raw_request TEXT,
    blocked     TINYINT      NOT NULL DEFAULT 0        -- 0 = allowed (vulnerable), 1 = blocked (patched)
);
CREATE INDEX idx_attack_logs_type ON attack_logs (attack_type);
CREATE INDEX idx_attack_logs_ts   ON attack_logs (ts);

-- ---------------------------------------------------------------------------
-- SCADA dashboard data
-- readings, pumps and valves are connected to reservoirs throught reservoir_id
-- ---------------------------------------------------------------------------
CREATE TABLE reservoirs (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    name          VARCHAR(64),
    location      VARCHAR(128),
    capacity_m3   INT,
    level_pct     DECIMAL(5,2),
    comm_status   VARCHAR(16) DEFAULT 'online',
    mode          VARCHAR(16) DEFAULT 'auto'      -- auto|manual
);

CREATE TABLE pumps (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    reservoir_id  INT,
    name          VARCHAR(64),
    speed_rpm     INT,
    status        VARCHAR(16) DEFAULT 'stopped'   -- running|stopped
);

CREATE TABLE valves (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    reservoir_id  INT,
    name          VARCHAR(64),
    position_pct  INT        DEFAULT 0            -- 0 = closed, 100 = fully open
);

-- per-minute measurements
CREATE TABLE readings (
    id            BIGINT AUTO_INCREMENT PRIMARY KEY,
    reservoir_id  INT,
    ts            DATETIME,
    level_pct     DECIMAL(5,2),
    volume_m3     INT,
    pressure_bar  DECIMAL(5,2),
    inflow_lps    DECIMAL(7,2),
    outflow_lps   DECIMAL(7,2)
);
