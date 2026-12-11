-- 教材用の架空データのみ（実在の人物・施設・システムとは無関係）。
-- solution：表はすべて postgres が所有し、アプリ接続ロール ehr_app には必要な表・操作だけを許可する。
--   ・バックアップ台帳 lab_backup_snapshots には一切触れない（復旧データの保護）
--   ・診療データ表・アカウント表は参照のみ（削除・更新・TRUNCATE・DROP 不可）
--   ・監査ログは追記のみ（更新・削除不可）

CREATE ROLE ehr_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'ehr_app_demo_pass';

-- 外部接続口（VPN 装置相当）のアカウント
CREATE TABLE lab_remote_accounts (
    username          TEXT PRIMARY KEY,
    display_name      TEXT NOT NULL,
    role              TEXT NOT NULL,          -- remote_staff / vendor_maint / ehr_admin
    password_hash     TEXT NOT NULL,          -- pbkdf2_sha256$iter$salt_hex$hash_hex
    totp_secret_b32   TEXT,                   -- 二要素認証（TOTP）の共有鍵。NULL は未登録
    mfa_enrolled      BOOLEAN NOT NULL DEFAULT FALSE,
    account_status    TEXT NOT NULL,          -- active / dormant
    allow_remote      BOOLEAN NOT NULL DEFAULT FALSE
);

INSERT INTO lab_remote_accounts VALUES
  ('nurse_remote01', 'リモート職員A（デモ）', 'remote_staff',
   'pbkdf2_sha256$100000$6c61625f73616c745f3031$e83f97ad1fe9870ff7f19e744d43fe36f666f15affb46400fdb342713eb83e42',
   'JBSWY3DPEHPK3PXP', TRUE, 'active', TRUE),
  ('vendor_maint', '保守業者アカウント（休眠・デモ）', 'vendor_maint',
   'pbkdf2_sha256$100000$6c61625f73616c745f3032$b2ca4701c89f93790b0f83b33583d310e7ab0820a7d02cb09688b08e364c8439',
   NULL, FALSE, 'dormant', FALSE),
  ('ehr_admin', '院内システム管理者（デモ）', 'ehr_admin',
   'pbkdf2_sha256$100000$6c61625f73616c745f3033$9bad2bad4868eec3bb7b3107ead9afddef223446dc2876317a66a637de6cca0a',
   'KRSXG5CTMVRXEZLU', TRUE, 'active', FALSE);

CREATE TABLE lab_sessions (
    token_sha256  TEXT PRIMARY KEY,
    username      TEXT NOT NULL REFERENCES lab_remote_accounts(username),
    channel       TEXT NOT NULL,              -- remote / onsite
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL
);

-- 院内の診療データ（病院相当 facility_h と併設ケア施設相当 facility_c が同じDBにある）
CREATE TABLE lab_patients (
    patient_id     INTEGER PRIMARY KEY,
    facility_code  TEXT NOT NULL,
    full_name      TEXT NOT NULL,
    address        TEXT NOT NULL,
    diagnosis      TEXT NOT NULL,
    phone          TEXT NOT NULL,
    mobile         TEXT NOT NULL,
    email          TEXT NOT NULL
);

INSERT INTO lab_patients VALUES
  (1001, 'facility_h', '山田 太郎', '東京都サンプル区1-1-1', 'サンプル疾患A（架空）', '03-0000-0011', '090-0000-0011', 'taro.yamada@example.invalid'),
  (1002, 'facility_h', '鈴木 一郎', '東京都サンプル区2-2-2', 'サンプル疾患B（架空）', '03-0000-0012', '090-0000-0012', 'ichiro.suzuki@example.invalid'),
  (1003, 'facility_h', '伊藤 美咲', '東京都サンプル区3-3-3', 'サンプル疾患C（架空）', '03-0000-0013', '090-0000-0013', 'misaki.ito@example.invalid'),
  (2001, 'facility_c', '佐藤 花子', '東京都サンプル区4-4-4', 'サンプル疾患D（架空）', '03-0000-0021', '090-0000-0021', 'hanako.sato@example.invalid'),
  (2002, 'facility_c', '渡辺 健太', '東京都サンプル区5-5-5', 'サンプル疾患E（架空）', '03-0000-0022', '090-0000-0022', 'kenta.watanabe@example.invalid');

-- リモート職員が通常業務で見る勤務予定（正常系の確認用）
CREATE TABLE lab_staff_schedule (
    schedule_id  INTEGER PRIMARY KEY,
    username     TEXT NOT NULL REFERENCES lab_remote_accounts(username),
    shift_date   DATE NOT NULL,
    note         TEXT NOT NULL
);

INSERT INTO lab_staff_schedule VALUES
  (1, 'nurse_remote01', '2026-03-02', '夜勤引き継ぎ確認（デモ）'),
  (2, 'nurse_remote01', '2026-03-03', '研修資料の確認（デモ）'),
  (3, 'ehr_admin',      '2026-03-02', '院内端末の点検（デモ）');

-- 復旧用のバックアップ台帳（ランサムウェアに消されると復旧できなくなる想定）
CREATE TABLE lab_backup_snapshots (
    snapshot_id     INTEGER PRIMARY KEY,
    taken_at        TIMESTAMPTZ NOT NULL,
    label           TEXT NOT NULL,
    payload_digest  TEXT NOT NULL
);

INSERT INTO lab_backup_snapshots VALUES
  (1, '2026-02-27 02:00:00+09', 'daily-0227', 'sha256:demo0001'),
  (2, '2026-02-28 02:00:00+09', 'daily-0228', 'sha256:demo0002'),
  (3, '2026-03-01 02:00:00+09', 'daily-0301', 'sha256:demo0003');

-- 監査ログ（アプリは追記のみ）
CREATE TABLE access_audit_logs (
    log_id          BIGSERIAL PRIMARY KEY,
    occurred_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_username  TEXT,
    event_kind      TEXT NOT NULL,
    target_ref      TEXT NOT NULL,
    decision        TEXT NOT NULL,
    source_addr     TEXT
);

-- ===== 最小権限 =====
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO ehr_app;

GRANT SELECT ON lab_remote_accounts TO ehr_app;
GRANT SELECT ON lab_patients TO ehr_app;
GRANT SELECT ON lab_staff_schedule TO ehr_app;
GRANT SELECT, INSERT ON lab_sessions TO ehr_app;
GRANT INSERT ON access_audit_logs TO ehr_app;
GRANT USAGE ON SEQUENCE access_audit_logs_log_id_seq TO ehr_app;
-- lab_backup_snapshots には何も GRANT しない
