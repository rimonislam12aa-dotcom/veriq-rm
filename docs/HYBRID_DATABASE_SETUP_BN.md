# VERIQ হাইব্রিড সার্চ অবকাঠামো — Phase 1: ডেটাবেস ও টেম্পোরারি স্টোরেজ সেটআপ গাইড

এই গাইডটি নতুন ব্যবহারকারীদের জন্য সহজ বাংলায় লেখা। Phase 1-এ আপনি **কোনো PostgreSQL বা পাসওয়ার্ড ছাড়াই** সাথে সাথেই **টেম্পোরারি লোকাল স্টোরেজ (SQLite)** দিয়ে VERIQ-এর বেসিক ওয়েব ক্রলার টেস্ট করতে পারবেন। পরবর্তীতে যখন বড় আকারে হাইব্রিড সার্চ চালাবেন, তখন নিচের ধাপ অনুসরণ করে **PostgreSQL 16** যুক্ত করতে পারবেন।

> **নিরাপত্তা নোট:** কোনো আসল পাসওয়ার্ড কোডে সেভ করা হয় না এবং আপনার বর্তমান VERIQ সার্চ, ফ্যাক্ট-চেকিং, Gemini বা Vercel সেটিংসে কোনো পরিবর্তন করা হয় না।

---

## ০. দ্রুত টেস্ট (PostgreSQL বা কোনো Environment Variable ছাড়াই — Phase 1 টেম্পোরারি মোড)

Phase 1-এ কোনো `.env` ফাইল, ডেটাবেস পাসওয়ার্ড বা `VERIQ_STORAGE` / `VERIQ_SQLITE_PATH` / `CRAWLER_DATA` এনভায়রনমেন্ট ভ্যারিয়েবল ম্যানুয়ালি বসানোর প্রয়োজন নেই। ডিফল্টভাবেই ক্রলার `sqlite` ব্যাকএন্ড এবং `data/veriq_crawler_temp.sqlite3` ফাইলে নিরাপদভাবে কাজ করে:

```bash
# ১. অফলাইন ক্রলার + বাংলা/ইংরেজি সার্চ ও SSRF নিরাপত্তা টেস্ট:
python3 -m crawler.cli smoke-test

# ২. সম্পূর্ণ Phase 1 ইউনিট টেস্ট স্যুট:
python3 -m unittest tests/crawler_phase1_test.py -v
```

যখন আপনি পরবর্তীতে **PostgreSQL 16** যুক্ত করতে প্রস্তুত হবেন, তখন নিচের ধাপ ১ থেকে ৯ অনুসরণ করুন (`docker compose --profile postgres up -d postgres`)।

---

## ১. PostgreSQL কী?

**PostgreSQL** হলো একটি নির্ভরযোগ্য ও ওপেন-সোর্স **রিলেশনাল ডেটাবেস (Database)**।  
VERIQ ভবিষ্যতে যেসব অনুমোদিত সরকারি, গবেষণামূলক ও সংবাদ ওয়েবসাইট থেকে ডকুমেন্ট সংগ্রহ করবে, সেগুলোর শিরোনাম, মূল লেখা, সংক্ষিপ্ত উদ্ধৃতি (excerpt), প্রকাশের তারিখ এবং সার্চ ইনডেক্স নিরাপদ ও সুশৃঙ্খলভাবে জমা রাখতে PostgreSQL ব্যবহার করা হবে।

এটিতে বিল্ট-ইন **Full-Text Search** এবং **pg_trgm** (বানান ও শব্দ-মিল খোঁজার এক্সটেনশন) রয়েছে, যা বাংলা ও ইংরেজি দ্রুত সার্চ করতে সাহায্য করে।

---

## ২. Docker কী?

**Docker** হলো একটি টুল যা একটি সফটওয়্যারকে (যেমন PostgreSQL 16) তার নিজস্ব বিচ্ছিন্ন পরিবেশে (**Container**) চালায়।  
এর সুবিধা হলো:
- আপনার কম্পিউটারে আলাদা করে PostgreSQL ইনস্টল ও কনফিগার করার ঝামেলা করতে হয় না।
- Windows, Linux এবং macOS-এ একইভাবে কাজ করে।
- আপনার কাজ শেষ হলে এক কমান্ডে ডেটাবেস চালু বা বন্ধ করা যায়, আর ডেটা আলাদা একটি **Volume**-এ (`veriq_pgdata`) নিরাপদে জমা থাকে।

**প্রয়োজনীয় সফটওয়্যার:**  
- **Windows / macOS:** [Docker Desktop](https://www.docker.com/products/docker-desktop/) ইনস্টল করে চালু রাখুন।  
- **Linux:** Docker Engine ও Docker Compose plugin ইনস্টল রাখুন।

---

## ৩. লোকাল পরিবেশ (`.env`) প্রস্তুত করা

ডেটাবেস চালু করার আগে `.env.example` থেকে `.env` ফাইল তৈরি করে আপনার নিজের শক্তিশালী লোকাল পাসওয়ার্ড দিন (কখনোই `.env` ফাইল GitHub-এ আপলোড করবেন না — `.gitignore` এটি ব্লক করে)।

**Linux / macOS (Bash/Zsh):**
```bash
cp .env.example .env
```

**Windows (PowerShell):**
```powershell
Copy-Item .env.example .env
```

এবার `.env` ফাইল খুলে অন্তত নিচের ভ্যারিয়েবলগুলোতে নিজের শক্তিশালী লোকাল পাসওয়ার্ড বসান (`CHANGE_ME_...` বদলে দিন):
```env
POSTGRES_DB="veriq_hybrid"
POSTGRES_USER="veriq_admin"
POSTGRES_PASSWORD="আপনার_শক্তিশালী_লোকাল_পাসওয়ার্ড"
VERIQ_PG_PORT="5432"
```
> লোকাল PostgreSQL সেটআপের জন্য `GEMINI_API_KEY` প্রয়োজন নেই।

---

## ৪. লোকাল ডেটাবেস কীভাবে চালু করবেন

প্রজেক্টের মূল ফোল্ডারে (যেখানে `docker-compose.yml` আছে) টার্মিনাল খুলে চালান:

**Linux / macOS এবং Windows (PowerShell) উভয়ের জন্যই একই কমান্ড:**
```bash
docker compose --profile postgres up -d postgres
```

ডেটাবেস সম্পূর্ণ প্রস্তুত (healthy) হয়েছে কি না দেখুন:
```bash
docker compose ps
```
`STATUS` ঘরে `(healthy)` দেখালে বুঝবেন PostgreSQL 16 সফলভাবে শুধু `127.0.0.1:5432`-এ চালু হয়েছে (বাইরের ইন্টারনেট থেকে সরাসরি অ্যাক্সেসযোগ্য নয়)।

---

## ৫. কীভাবে Migration প্রয়োগ করবেন (টেবিল ও সার্চ ইনডেক্স তৈরি)

প্রজেক্টের `db/migrations/001_init_hybrid_schema.sql` ফাইলে `pgcrypto`, `pg_trgm`, ৪টি টেবিল (`crawl_domains`, `crawl_urls`, `documents`, `crawl_runs`) এবং বাংলা/ইংরেজি সার্চ ইনডেক্স রয়েছে।

**Linux / macOS (Bash/Zsh):**
```bash
set -a; source .env; set +a
docker compose exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" < db/migrations/001_init_hybrid_schema.sql
```

**Windows (PowerShell):**
```powershell
Get-Content .env | ForEach-Object {
  if ($_ -match '^\s*([^#][^=]*)=(.*)$') {
    $name = $matches[1].Trim()
    $val = $matches[2].Trim().Trim('"')
    Set-Item -Path "env:$name" -Value $val
  }
}
Get-Content db/migrations/001_init_hybrid_schema.sql -Raw | docker compose exec -T postgres psql -U $env:POSTGRES_USER -d $env:POSTGRES_DB
```

---

## ৬. কীভাবে দুটি ডেটাবেস Role তৈরি করবেন (সর্বনিম্ন অনুমতিসহ)

নিরাপত্তার জন্য VERIQ দুটি আলাদা ডেটাবেস রোল ব্যবহার করবে:
1. `veriq_crawler_rw` — ক্রলারের জন্য (`crawl_domains`, `crawl_urls`, `documents`, `crawl_runs` টেবিলে শুধু `SELECT`, `INSERT`, `UPDATE`; কোনো `DELETE` বা অ্যাডমিন ক্ষমতা নেই)।
2. `veriq_api_ro` — পাবলিক সার্চ API-এর জন্য (শুধুমাত্র `documents` ও `crawl_domains` টেবিলে `SELECT`; `crawl_urls` বা `crawl_runs` দেখার কোনো অনুমতি নেই)।

প্রথমে প্রতিটি রোলের জন্য অফলাইনে **SCRAM-SHA-256 verifier** তৈরি করুন (যাতে প্লেইনটেক্সট পাসওয়ার্ড কখনোই shell history বা PostgreSQL statement log-এ না যায়):

**Linux / macOS (Bash/Zsh):**
```bash
export VERIQ_CRAWLER_PG_VERIFIER="$(npx tsx scripts/hash-pg-scram.ts)"
export VERIQ_API_RO_PG_VERIFIER="$(npx tsx scripts/hash-pg-scram.ts)"
export VERIQ_API_ADMIN_PG_VERIFIER="$(npx tsx scripts/hash-pg-scram.ts)"

docker compose exec -T \
  -e VERIQ_CRAWLER_PG_VERIFIER \
  -e VERIQ_API_RO_PG_VERIFIER \
  -e VERIQ_API_ADMIN_PG_VERIFIER \
  postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" < db/roles/002_provision_roles.sql

docker compose exec -T \
  -e VERIQ_API_ADMIN_PG_VERIFIER \
  postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" < db/roles/003_phase2_admin_roles.sql
```
*(একসাথে Phase 1 + Phase 2 সব রোল ঠিক ক্রমে প্রোভিশন করতে হলে হোস্ট `psql` দিয়ে `db/roles/provision_all_roles.sql` চালান, অথবা ক্রমানুসারে `002_provision_roles.sql` তারপর `003_phase2_admin_roles.sql` চালান।)*

**Windows (PowerShell):**
```powershell
$env:VERIQ_CRAWLER_PG_VERIFIER = (npx tsx scripts/hash-pg-scram.ts)
$env:VERIQ_API_RO_PG_VERIFIER = (npx tsx scripts/hash-pg-scram.ts)

Get-Content db/roles/002_provision_roles.sql -Raw | docker compose exec -T `
  -e VERIQ_CRAWLER_PG_VERIFIER="$env:VERIQ_CRAWLER_PG_VERIFIER" `
  -e VERIQ_API_RO_PG_VERIFIER="$env:VERIQ_API_RO_PG_VERIFIER" `
  postgres psql -U $env:POSTGRES_USER -d $env:POSTGRES_DB
```

এরপর আপনার `.env` ফাইলের `DATABASE_URL` (ভবিষ্যতের Phase 2–4-এর জন্য; কখনোই `VITE_` প্রিফিক্স দিয়ে লিখবেন না) কনফিগার করবেন।

---

## ৭. ডেটাবেস, এক্সটেনশন, টেবিল এবং Role Permissions কীভাবে যাচাই করবেন

### ক) এক্সটেনশন, টেবিল ও ইনডেক্স যাচাই

**Linux / macOS:**
```bash
docker compose exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "
SELECT extname, extversion FROM pg_extension WHERE extname IN ('pgcrypto', 'pg_trgm');
SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename;
SELECT indexname, tablename FROM pg_indexes WHERE schemaname = 'public' ORDER BY tablename, indexname;
"
```

**Windows (PowerShell):**
```powershell
docker compose exec -T postgres psql -U $env:POSTGRES_USER -d $env:POSTGRES_DB -c "SELECT extname, extversion FROM pg_extension WHERE extname IN ('pgcrypto', 'pg_trgm'); SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename;"
```

### খ) Role-গুলোর সীমিত অনুমতি যাচাই

১. **`veriq_api_ro` যেন `documents` ও `crawl_domains` পড়তে পারে, কিন্তু `crawl_urls` বা `crawl_runs` পড়তে না পারে এবং কোনো কিছু `INSERT/DELETE` করতে না পারে:**

**Linux / macOS:**
```bash
# এটি সফল হওয়া উচিত (0 rows দেখাবে):
PGPASSWORD="$VERIQ_API_RO_PASSWORD" docker compose exec -T -e PGPASSWORD="$VERIQ_API_RO_PASSWORD" postgres \
  psql -U veriq_api_ro -d "$POSTGRES_DB" -c "SELECT count(*) FROM public.documents;"

# নিচের দুটি অবশ্যই permission denied দেখাবে (নিরাপত্তা পাস):
docker compose exec -T -e PGPASSWORD="$VERIQ_API_RO_PASSWORD" postgres \
  psql -U veriq_api_ro -d "$POSTGRES_DB" -c "SELECT count(*) FROM public.crawl_urls;"

docker compose exec -T -e PGPASSWORD="$VERIQ_API_RO_PASSWORD" postgres \
  psql -U veriq_api_ro -d "$POSTGRES_DB" -c "SELECT count(*) FROM public.crawl_runs;"
```

**Windows (PowerShell):**
```powershell
# documents পড়তে পারবে:
docker compose exec -T -e PGPASSWORD=$env:VERIQ_API_RO_PASSWORD postgres psql -U veriq_api_ro -d $env:POSTGRES_DB -c "SELECT count(*) FROM public.documents;"

# নিচের দুটি permission denied দেখাবে (এটিই প্রত্যাশিত):
docker compose exec -T -e PGPASSWORD=$env:VERIQ_API_RO_PASSWORD postgres psql -U veriq_api_ro -d $env:POSTGRES_DB -c "SELECT count(*) FROM public.crawl_urls;"
docker compose exec -T -e PGPASSWORD=$env:VERIQ_API_RO_PASSWORD postgres psql -U veriq_api_ro -d $env:POSTGRES_DB -c "SELECT count(*) FROM public.crawl_runs;"
```

২. **`veriq_crawler_rw` যেন `crawl_runs`-এ পড়তে/লিখতে পারে কিন্তু `DELETE` করতে না পারে:**

```bash
docker compose exec -T -e PGPASSWORD="$VERIQ_CRAWLER_DB_PASSWORD" postgres \
  psql -U veriq_crawler_rw -d "$POSTGRES_DB" -c "SELECT count(*) FROM public.crawl_runs;"
```

---

## ৮. কীভাবে নিরাপদে ডেটাবেস বন্ধ করবেন

আপনার জমা রাখা ডেটা অক্ষত রেখে শুধু কনটেইনার থামাতে:
```bash
docker compose stop postgres
```
অথবা কনটেইনার সরাতে (ভলিউম `veriq_pgdata` এবং সব ডেটা নিরাপদ থাকবে):
```bash
docker compose down
```

> **সতর্কতা:** কখনোই `docker compose down -v` চালাবেন না, কারণ `-v` দিলে লোকাল ডেটাবেস ভলিউম (`veriq_pgdata`) ও সব জমা রাখা ডকুমেন্ট মুছে যাবে।

---

## ৯. কীভাবে ডেটাবেস ব্যাকআপ ও রিস্টোর করবেন

ব্যাকআপ ফাইল প্রজেক্টের বাইরের কোনো নিরাপদ ফোল্ডারে (যেমন `~/veriq-backups/` বা ডেস্কটপে) রাখা ভালো, যেন দুর্ঘটনাবশত রিপোজিটরিতে না যায়।

### ব্যাকআপ নেওয়া (`pg_dump`)

**Linux / macOS:**
```bash
mkdir -p ~/veriq-backups
docker compose exec -T postgres pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc > ~/veriq-backups/veriq_hybrid_$(date +%Y%m%d_%H%M%S).dump
```

**Windows (PowerShell):**
```powershell
New-Item -ItemType Directory -Force -Path "$HOME\veriq-backups" | Out-Null
$ts = Get-Date -Format "yyyyMMdd_HHmmss"
docker compose exec -T postgres pg_dump -U $env:POSTGRES_USER -d $env:POSTGRES_DB -Fc > "$HOME\veriq-backups\veriq_hybrid_$ts.dump"
```

### ব্যাকআপ থেকে রিস্টোর করা (`pg_restore`)

**Linux / macOS:**
```bash
docker compose exec -T postgres pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists < ~/veriq-backups/আপনার_ব্যাকআপ_ফাইল.dump
```

**Windows (PowerShell):**
```powershell
Get-Content -Encoding Byte "$HOME\veriq-backups\আপনার_ব্যাকআপ_ফাইল.dump" -Raw | docker compose exec -T postgres pg_restore -U $env:POSTGRES_USER -d $env:POSTGRES_DB --clean --if-exists
```
*(দ্রষ্টব্য: PowerShell 7+-এ `Get-Content -AsByteStream -Raw` ব্যবহার করুন।)*
