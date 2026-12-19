-- 教材用の地域掲示板（非公式・架空データ）。氏名・生年月日・ニックネーム・連絡先はすべて架空です。
-- 修正前の main ブランチの構成：アプリ用ロール board_app がすべてのテーブルの所有者。
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE ROLE board_app LOGIN PASSWORD 'board_app_demo_pass';
GRANT CREATE ON SCHEMA public TO board_app;
SET ROLE board_app;

CREATE TABLE lab_meta (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
);

-- 会員。password_hash は pgcrypto の crypt()（bcrypt）。role は member / admin（運営の審査担当）
CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    login_id TEXT NOT NULL UNIQUE,
    nickname TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('member', 'admin')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ログインのセッション。トークンそのものは保存せず SHA-256 だけを持つ
CREATE TABLE sessions (
    token_sha256 TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ
);

-- 本人確認の状態（1会員1行）。full_name_norm は空白を除いて NFKC で正規化した氏名
CREATE TABLE identity_records (
    user_id INTEGER PRIMARY KEY REFERENCES users(id),
    full_name_norm TEXT NOT NULL,
    birth_date DATE NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('under_review', 'verified')),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 本人確認の申請の記録（運営の審査の一覧に出る）
CREATE TABLE identity_applications (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    full_name_norm TEXT NOT NULL,
    birth_date DATE NOT NULL,
    result TEXT NOT NULL,
    duplicate_of_user_id INTEGER REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 新着通知のために会員が保存した検索条件
CREATE TABLE saved_searches (
    id SERIAL PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    keyword TEXT NOT NULL,
    prefecture TEXT,
    category TEXT,
    genre TEXT,
    price_min INTEGER,
    price_max INTEGER,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 監査記録（main ではアプリから何も書かれない）
CREATE TABLE security_audit_logs (
    log_id BIGSERIAL PRIMARY KEY,
    logged_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_user_id INTEGER,
    event TEXT NOT NULL,
    target_ref TEXT,
    outcome TEXT NOT NULL
);

INSERT INTO lab_meta (k, v) VALUES ('seed', 'dedupe-v1');

-- 架空の会員。パスワードはデモ用の固定値（README 参照）
INSERT INTO users (id, login_id, nickname, password_hash, role) VALUES
    (1, 'member_a', 'みどり台の自転車', crypt('demo-pass-member-a', gen_salt('bf', 6)), 'member'),
    (2, 'member_b', 'さくら通りの猫', crypt('demo-pass-member-b', gen_salt('bf', 6)), 'member'),
    (3, 'member_c', 'はじめての出品者', crypt('demo-pass-member-c', gen_salt('bf', 6)), 'member'),
    (4, 'member_d', 'ひだまり台の古道具', crypt('demo-pass-member-d', gen_salt('bf', 6)), 'member'),
    (9, 'operator', '運営（審査担当）', crypt('demo-pass-operator', gen_salt('bf', 6)), 'admin');
SELECT setval('users_id_seq', 100);

-- 会員A・会員Bは本人確認済み。会員Cは会員Bと同じ人の2つめのアカウント（未確認）。会員Dは未確認
INSERT INTO identity_records (user_id, full_name_norm, birth_date, status) VALUES
    (1, '佐藤一郎', '1985-11-23', 'verified'),
    (2, '山田花子', '1990-04-01', 'verified');

INSERT INTO saved_searches (id, owner_id, keyword, prefecture, category, genre, price_min, price_max) VALUES
    (201, 1, 'ベビーカー', '東京都', 'ベビー用品', NULL, 0, 5000),
    (202, 2, '子ども用 自転車 24インチ 090-0000-0001 まで連絡ください', '神奈川県', '自転車', '子ども用', 0, 8000),
    (203, 2, '本棚 幅90cm 連絡は hanako.lab@example.invalid', '神奈川県', '家具', '収納', 0, 3000);
SELECT setval('saved_searches_id_seq', 1000);

RESET ROLE;
