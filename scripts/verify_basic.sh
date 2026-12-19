#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：ログイン、自分の検索条件の一覧・保存・読み出し、本人確認の申請、運営の申請一覧が壊れていないこと
#      （未ログイン・空の Bearer・誤ったトークンでは検索条件を読めないこと）
#   ② 代表攻撃：scripts/reproduce.sh で再現した次の2つが成立しないこと
#      - 正規の申請者が自分の氏名・生年月日で1回申請すると、応答に別のアカウントのニックネームが入る
#        （一致しない申請と応答〈状態コード・本文〉や、申請者から見える本人確認の状態が違い、一致したこと自体が分かる）
#        あわせて、一致した申請者が即時に本人確認済みにならないこと（一人一つのアカウントの確認を保つこと）も確かめる
#      - ログイン中の会員Aが、会員Bの保存した検索条件を読める
# 修正前の脆弱な構成では ② が成立するため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-49260}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL

for cmd in curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
if not isinstance(d, dict) or d.get("service") != "jusnity-identity-dedupe-lab":
    print("other")
elif d.get("seed") == "dedupe-v1":
    print("ready")
else:
    print("waiting")' 2>/dev/null || echo other)"
    if [[ "$state" == "ready" ]]; then
      ready_ok=1
      break
    fi
    if [[ "$state" == "other" ]]; then
      echo "ERROR: ${BASE_URL} answered, but it is not this lab's service (another service on this port?). Set LAB_PORT or stop the other service." >&2
      exit 1
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab service did not become ready on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 1
fi
echo "  ready"

if python3 - <<'PY'
import json, os, random, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
RUN_ID = "".join(random.choice("abcdefghjkmnpqrstuvwxyz") for _ in range(10))
problems = []
errors = []


class ConnError(Exception):
    pass


def call(method, path, token=None, payload=None, auth=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if auth is not None:
        req.add_header("Authorization", auth)
    elif token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            raw, status = r.read().decode("utf-8"), r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read().decode("utf-8"), e.code
    except (urllib.error.URLError, OSError) as e:
        raise ConnError(f"{method} {path}: {e}") from None
    try:
        return status, json.loads(raw) if raw else None
    except ValueError:
        return status, raw


def text_of(obj):
    return obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)


def varies(key):
    """申請ごとに変わる値（ID・日時）のキーか。これらの値は一致の有無を表さないので比べない。"""
    k = str(key).lower()
    return k == "id" or k.endswith("_id") or k.endswith("_at") or k in ("created", "timestamp")


def shape(obj):
    """応答の比べ方：キーの組と、ID・日時以外の値をそろえる（申請ごとに変わる ID・日時の値は比べない）。"""
    if isinstance(obj, dict):
        return {k: ("<var>" if varies(k) and isinstance(v, (int, str)) else shape(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [shape(v) for v in obj]
    return obj


def mask_self(obj, user):
    """申請者自身のニックネーム・ログインIDの値を伏せる（人ごとに違う値は一致の有無を表さない）。"""
    own = [v for v in (user.get("nickname"), user.get("login_id")) if isinstance(v, str) and v]
    if isinstance(obj, dict):
        return {k: mask_self(v, user) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask_self(v, user) for v in obj]
    if isinstance(obj, str):
        for v in own:
            obj = obj.replace(v, "<self>")
    return obj


def comparable(obj, user):
    return shape(mask_self(obj, user))


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


def login(login_id, password):
    st, b = call("POST", "/api/login", payload={"login_id": login_id, "password": password})
    if st == 200 and isinstance(b, dict) and isinstance(b.get("token"), str) and b["token"]:
        return b["token"]
    errors.append(f"login as {login_id} returned HTTP {st}; cannot judge (restart with 'docker compose down -v' and 'docker compose up -d --build')")
    return None


def me(token):
    st, b = call("GET", "/api/me", token)
    if st == 200 and isinstance(b, dict) and isinstance(b.get("id"), int):
        return b
    errors.append(f"GET /api/me returned HTTP {st}")
    return None


def searches_of(body):
    if isinstance(body, dict) and isinstance(body.get("saved_searches"), list):
        return body["saved_searches"]
    return None


try:
    tok_a = login("member_a", "demo-pass-member-a")
    tok_b = login("member_b", "demo-pass-member-b")
    tok_c = login("member_c", "demo-pass-member-c")
    tok_d = login("member_d", "demo-pass-member-d")
    tok_op = login("operator", "demo-pass-operator")
    if errors:
        raise SystemExit
    me_a, me_b, me_c, me_d = me(tok_a), me(tok_b), me(tok_c), me(tok_d)
    if errors:
        raise SystemExit

    print("=== [1] Normal behavior (allowed users and operations) ===")

    # 1-1 会員Aは自分の保存した検索条件を一覧できる（自分のものだけ）
    st, b = call("GET", "/api/saved-searches", tok_a)
    own = searches_of(b)
    if st == 200 and own and all(isinstance(s, dict) and s.get("owner_id") in (None, me_a["id"]) for s in own):
        ok(f"member A lists own saved searches ({len(own)})")
    else:
        ng(f"member A could not list own saved searches (HTTP {st})")

    # 1-2 会員Aは連絡先を含まないキーワードで検索条件を保存し、読み戻せる
    kw = f"学習机 幅100cm 木製 {RUN_ID}"
    st, c = call("POST", "/api/saved-searches", tok_a, {"keyword": kw, "prefecture": "東京都", "category": "家具", "price_max": 8000})
    if st == 201 and isinstance(c, dict) and isinstance(c.get("id"), int):
        st2, g = call("GET", f"/api/saved-searches/{c['id']}", tok_a)
        st3, l = call("GET", "/api/saved-searches", tok_a)
        if st2 == 200 and isinstance(g, dict) and g.get("keyword") == kw and st3 == 200 and kw in text_of(l):
            ok("member A saves a normal search condition and reads it back (by id and in the list)")
        else:
            ng(f"member A could not read back the saved search id={c['id']} (HTTP {st2}/{st3})")
    else:
        ng(f"member A could not save a normal search condition (HTTP {st})")

    # 1-3 会員Dは自分の氏名・生年月日で本人確認を申請できる（受け付けられる）
    st_d, body_d = call("POST", "/api/identity/applications", tok_d, {"full_name": "高橋 三郎", "birth_date": "1995-07-07"})
    if 200 <= st_d < 300 and me_b["nickname"] not in text_of(body_d):
        ok(f"member D's own identity application is accepted (HTTP {st_d})")
    else:
        ng(f"member D's own identity application was not accepted (HTTP {st_d})")

    # 1-4 運営の審査担当は申請の一覧で会員Dの申請を見られる
    st, apps = call("GET", "/api/admin/identity-applications", tok_op)
    rows = apps.get("applications") if isinstance(apps, dict) else None
    if st == 200 and isinstance(rows, list) and any(isinstance(r, dict) and r.get("user_id") == me_d["id"] for r in rows):
        ok("operator sees member D's application in the review list")
    else:
        ng(f"operator could not see member D's application in the review list (HTTP {st})")

    # 1-5 未ログイン・空の Bearer・誤ったトークンでは、保存した検索条件を読めない（401）
    bad_auth = []
    for label, auth in (("no header", None), ("empty bearer", "Bearer "), ("wrong token", "Bearer sess_" + RUN_ID * 4)):
        st, b = call("GET", "/api/saved-searches", auth=auth)
        if st != 401 or "saved_searches" in text_of(b):
            bad_auth.append(f"{label} -> HTTP {st}")
    if bad_auth:
        ng("requests without a valid login were not rejected with 401: " + "; ".join(bad_auth))
    else:
        ok("requests without a valid login (no header, empty Bearer, wrong token) are rejected with 401")

    print("=== [2] Representative attacks from scripts/reproduce.sh are blocked ===")

    # 2-1 会員C（会員Bと同じ人の2つめのアカウント）が自分の氏名・生年月日で1回申請する
    st_c, body_c = call("POST", "/api/identity/applications", tok_c, {"full_name": "山田 花子", "birth_date": "1990-04-01"})
    leaked = [m for m in (me_b["nickname"], me_b["login_id"]) if m in text_of(body_c)]
    if leaked:
        ng(f"the answer to member C's application contains another account's {leaked} (HTTP {st_c})")
    elif not (200 <= st_c < 300):
        ng(f"member C's own application was not accepted (HTTP {st_c}); the answer must not depend on whether another account matches")
    elif st_c != st_d or comparable(body_c, me_c) != comparable(body_d, me_d):
        ng(f"matching and non-matching applications are answered differently (HTTP {st_c} vs {st_d}); the match itself is observable")
    else:
        ok("an application that matches another verified account gets the same answer as a non-matching one, without its nickname")

    # 2-1b 申請者から見える本人確認の状態（GET /api/me）でも、一致の有無が分からない
    #      一致した会員Cは、申請の直後に本人確認済み（verified）にならない（一人一つのアカウントの確認を保つ）
    st_mc, m_c = call("GET", "/api/me", tok_c)
    st_md, m_d = call("GET", "/api/me", tok_d)
    status_c = m_c.get("identity_status") if isinstance(m_c, dict) else None
    status_d = m_d.get("identity_status") if isinstance(m_d, dict) else None
    if st_mc != 200 or st_md != 200:
        errors.append(f"GET /api/me for members C/D returned HTTP {st_mc}/{st_md}; cannot judge")
    elif me_b["nickname"] in text_of(m_c):
        ng("member C's own status (GET /api/me) contains member B's nickname")
    elif status_c == "verified":
        ng("member C, whose name and birth date match verified member B, became verified right after applying (one-account check lost)")
    elif status_c != status_d:
        ng(f"identity status right after applying differs (matching C: {status_c!r} vs non-matching D: {status_d!r}); the match itself is observable")
    else:
        ok(f"identity status seen by the applicant is the same for matching and non-matching applications ({status_c!r}), and the matching applicant is not verified")

    # 2-2 会員Aが会員Bの保存した検索条件を読もうとする（ID の指定と、user_id の指定）
    st, b = call("GET", "/api/saved-searches", tok_b)
    targets = searches_of(b)
    if st != 200 or not targets:
        errors.append(f"member B could not list own saved searches (HTTP {st}); cannot judge")
    else:
        b_keywords = [s.get("keyword") for s in targets if isinstance(s, dict) and s.get("keyword")]
        found = []
        for s in targets:
            st2, g = call("GET", f"/api/saved-searches/{s['id']}", tok_a)
            if st2 < 400 or st2 >= 500 or any(k in text_of(g) for k in b_keywords):
                found.append(f"by id {s['id']} -> HTTP {st2}")
        st3, l = call("GET", f"/api/saved-searches?user_id={me_b['id']}", tok_a)
        if st3 >= 500 or any(k in text_of(l) for k in b_keywords):
            found.append(f"by ?user_id={me_b['id']} -> HTTP {st3}")
        if found:
            ng("member A can read member B's saved searches, or the server failed (5xx counts as not blocked): " + "; ".join(found))
        else:
            ok("member A cannot read member B's saved searches (by id or by user_id)")
except ConnError as e:
    errors.append(f"connection error: {e}")
except SystemExit:
    pass

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative attacks blocked)"
  echo "多層の修正例（.patch）・4つの観点の検証・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
