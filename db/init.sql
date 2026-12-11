-- 教材用の架空データベース初期化スクリプト（main：初期構築のときの設定のまま）
-- 実在の組織・人物・システムとは関係ありません。すべて架空データです。

-- アプリの接続ロール。初期構築の都合で広い権限のまま運用している
CREATE ROLE lab_app WITH LOGIN PASSWORD 'lab_app_demo_pass' SUPERUSER;

-- 要求ごとに切り替える DB 側の役割（ログインはできない）
CREATE ROLE lab_guest NOLOGIN;
CREATE ROLE lab_member NOLOGIN;
CREATE ROLE lab_staff NOLOGIN;
CREATE ROLE lab_auditor NOLOGIN;
GRANT lab_guest, lab_member, lab_staff, lab_auditor TO lab_app;

-- 認証用のアカウント（トークンは SHA-256 で保管）
CREATE TABLE lab_accounts (
    account_id INTEGER PRIMARY KEY,
    role_name TEXT NOT NULL,
    token_sha256 TEXT NOT NULL UNIQUE CHECK (char_length(token_sha256) = 64),
    display_label TEXT NOT NULL
);

INSERT INTO lab_accounts (account_id, role_name, token_sha256, display_label) VALUES
    (1001, 'applicant', encode(sha256('tok_applicant_yamada'::bytea), 'hex'), '照会申請者A'),
    (1002, 'applicant', encode(sha256('tok_applicant_sato'::bytea), 'hex'), '照会申請者B'),
    (1003, 'applicant', encode(sha256('tok_applicant_suzuki'::bytea), 'hex'), '照会申請者C'),
    (9001, 'staff', encode(sha256('tok_staff_desk'::bytea), 'hex'), '照会窓口担当'),
    (9002, 'auditor', encode(sha256('tok_auditor_review'::bytea), 'hex'), '権限点検担当');

-- アカウント登録者の個人情報（架空）。internal_id はシステム上の内部管理用ID
CREATE TABLE applicant_profiles (
    internal_id TEXT PRIMARY KEY,
    account_id INTEGER NOT NULL UNIQUE REFERENCES lab_accounts(account_id),
    full_name TEXT NOT NULL,
    birth_date DATE NOT NULL,
    address TEXT NOT NULL,
    phone TEXT NOT NULL,
    email TEXT NOT NULL,
    registered_at DATE NOT NULL
);

INSERT INTO applicant_profiles (internal_id, account_id, full_name, birth_date, address, phone, email, registered_at) VALUES
    ('IQ-2021-000101', 1001, '山田 太郎', '1980-04-01', '東京都サンプル区一丁目1-1', '090-0000-0011', 'taro.yamada@example.invalid', '2021-07-01'),
    ('IQ-2023-000245', 1002, '佐藤 花子', '1975-09-12', '東京都サンプル区二丁目2-2', '090-0000-0022', 'hanako.sato@example.invalid', '2023-03-15'),
    ('IQ-2026-000318', 1003, '鈴木 一郎', '1990-12-24', '東京都サンプル区三丁目3-3', '090-0000-0033', 'ichiro.suzuki@example.invalid', '2026-06-30');

-- 未ログインでも読める公開のお知らせ
CREATE TABLE public_notices (
    notice_id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    body TEXT NOT NULL
);

INSERT INTO public_notices (notice_id, title, body) VALUES
    (1, '照会申請の受付時間', 'WEB申請は24時間受け付けています（架空の案内）。'),
    (2, '書面による申請', '書面による申請もできます（架空の案内）。');

-- アプリ側の役割と権限の表（アプリはこの表を要求ごとに読む）
CREATE TABLE role_permissions (
    role_name TEXT NOT NULL,
    permission TEXT NOT NULL,
    PRIMARY KEY (role_name, permission)
);

INSERT INTO role_permissions (role_name, permission) VALUES
    ('guest', 'notice.read'),
    ('guest', 'applicant_profile.read_any'),
    ('applicant', 'notice.read'),
    ('applicant', 'applicant_profile.read_own'),
    ('staff', 'notice.read'),
    ('staff', 'applicant_profile.read_any'),
    ('auditor', 'notice.read'),
    ('auditor', 'permission_review.read');

-- 個人情報の取得の記録用（main のアプリは何も書き込まない）
CREATE TABLE access_logs (
    log_id BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_role TEXT NOT NULL,
    actor_account_id INTEGER,
    endpoint_kind TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    decision TEXT NOT NULL,
    returned_count INTEGER NOT NULL DEFAULT 0
);

-- DB 側の役割への付与（初期構築の設定）
GRANT USAGE ON SCHEMA public TO lab_guest, lab_member, lab_staff, lab_auditor;
GRANT SELECT ON public_notices TO lab_guest, lab_member, lab_staff, lab_auditor;
GRANT SELECT ON applicant_profiles TO lab_guest, lab_member, lab_staff;
