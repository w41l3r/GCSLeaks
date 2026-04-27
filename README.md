# GCSleaks

Google Cloud Storage (GCS) bucket enumerator for bug bounty and security research.

> **Why HTTP and not DNS?**
> Every `storage.googleapis.com` request resolves regardless of whether the bucket exists — DNS tells you nothing. The reliable signal is HTTP: the status code and the `<Code>` field in the GCS XML response.

## How it works

1. **Bucket probe** — sends an anonymous `GET` to `storage.googleapis.com/<bucket>` and classifies the response.
2. **Path brute-force** *(optional, `-paths`)* — for every confirmed bucket, tests each word in the paths wordlist as an object prefix (directory) and as an exact object key.
3. **Write permission check** *(optional, `-check-write`)* — for every confirmed bucket, attempts an anonymous `PUT` of a temporary object and immediately `DELETE`s it on success.
4. **Authenticated probe** *(optional, `-auth`)* — runs `gcloud storage ls gs://<bucket>` using the active `gcloud` CLI session to test access with real credentials.
5. **Firebase Storage** *(optional, `-firebase`)* — automatically tests `<word>.appspot.com` and `<word>.firebasestorage.app` variants for every word in the wordlist.

## Installation

Requires Go 1.18+.

```bash
git clone https://github.com/YOUR_USER/GCSleaks
cd GCSleaks
go build -o gcsl .
```

For authenticated mode, also install the [Google Cloud SDK](https://cloud.google.com/sdk/docs/install).

## Usage

```bash
./gcsl -w wordlist.txt [options]
```

### Options

| Flag | Default | Description |
|------|---------|-------------|
| `-w` | *(required)* | Wordlist for bucket names (one per line) |
| `-paths` | — | Wordlist for path/directory brute-force on found buckets |
| `-path-threads` | `10` | Concurrent path probes per bucket |
| `-t` | `50` | Concurrent bucket threads |
| `-timeout` | `5` | HTTP timeout in seconds (auth probe uses a fixed 30 s) |
| `-prefix` | — | Prefix to prepend to every word (e.g. `acme-`) |
| `-suffix` | — | Suffix to append to every word (e.g. `-prod`) |
| `-found` | `false` | Only print buckets that exist (suppress 404s) |
| `-check-write` | `false` | Test anonymous write access (PUT + immediate DELETE) |
| `-auth` | `false` | Authenticated mode: test access via `gcloud` CLI |
| `-firebase` | `false` | Also test `<word>.appspot.com` and `<word>.firebasestorage.app` variants |
| `-o` | — | Save hits to output file (only writes existing buckets) |
| `-q` | `false` | Quiet mode — suppress banner and summary |

### Examples

```bash
# Basic enumeration
./gcsl -w wordlists/buckets.txt

# Only existing buckets, save to file
./gcsl -w wordlists/buckets.txt -found -o hits.txt

# Path brute-force on found buckets
./gcsl -w wordlists/buckets.txt -paths wordlists/paths.txt -found

# Target-specific: prefix + paths + write check
./gcsl -w wordlists/buckets.txt -prefix "acme-" -paths wordlists/paths.txt -check-write -found

# Firebase Storage: probe .appspot.com and .firebasestorage.app variants
./gcsl -w wordlists/buckets.txt -firebase -found

# Firebase + prefix (e.g. company project IDs)
./gcsl -w wordlists/buckets.txt -prefix "acme-" -firebase -check-write -found

# Full pipeline: paths + write check + authenticated probe
./gcsl -w wordlists/buckets.txt -prefix "acme-" -paths wordlists/paths.txt -check-write -auth -found

# Full pipeline, quiet mode, custom concurrency, output to file
./gcsl -w wordlists/buckets.txt -paths wordlists/paths.txt -t 30 -path-threads 20 -found -o hits.txt -q
```

## Output

### Anonymous mode with path brute-force

```
[ ] storage.googleapis.com/nonexistent-bucket
[+] storage.googleapis.com/target-prod       403 AccessDenied
    [---] /logs    → 403 AccessDenied
    [---] /config  → 403 AccessDenied
[RP] storage.googleapis.com/target-data      403 UserProjectMissing (Requester Pays bucket)
[!] storage.googleapis.com/target-assets     LISTING ENABLED — 142 object(s)
    keys: index.html, images/logo.png, data/export.csv, config/settings.json, db/users.sql
    [DIR] /logs/        → 23 object(s)
    [DIR] /backups/     → 5 object(s)
    [OBJ] /config.json  → object exists

[*] done — checked: 400 | found: 3 | public: 1
```

### With write check (`-check-write`)

```
[!] storage.googleapis.com/target-assets     LISTING ENABLED — 142 object(s)
    keys: index.html, images/logo.png, data/export.csv
    [WR!] write access confirmed — object uploaded and deleted
    [DIR] /logs/    → 23 object(s)
    [DIR] /backups/ → 5 object(s)

[*] done — checked: 400 | found: 3 | public: 1 | write-access: 1
```

### With Firebase (`-firebase`)

```
[ ] storage.googleapis.com/acme
[!] storage.googleapis.com/acme.appspot.com      LISTING ENABLED — 38 object(s)
    keys: index.html, app.js, styles.css, uploads/user_data.json, ...
    [WR!] write access confirmed — object uploaded and deleted
[ ] storage.googleapis.com/acme.firebasestorage.app
```

### Authenticated mode (`-auth`)

```
[+] storage.googleapis.com/target-prod       403 AccessDenied
    [---] /logs    → 403 AccessDenied
    [AUTH] ACCESS GRANTED — 20 object(s): db-backup-2024.sql.gz, users.csv, secrets.env, ...

[*] done — checked: 400 | found: 3 | public: 1 | auth-access: 2
```

### Tag reference

| Tag | Meaning |
|-----|---------|
| `[ ]` | `404 NoSuchBucket` — bucket does not exist |
| `[+]` | Bucket exists — access denied |
| `[!]` | Bucket exists — **anonymous listing enabled** (critical finding) |
| `[RP]` | Bucket exists — **Requester Pays** (billing project required) |
| `[WR!]` | **Anonymous write confirmed** — object uploaded and deleted (critical finding) |
| `[DIR]` | Path is a non-empty prefix ("directory" with objects) |
| `[OBJ]` | Path is a directly accessible object |
| `[DIR+OBJ]` | Non-empty prefix AND an exact object at the same key |
| `[---]` | Path exists but access denied (403) |
| `[AUTH] ACCESS GRANTED` | Authenticated access confirmed — object list included |
| `[AUTH] access denied` | Credentials don't have access to this bucket |

## HTTP status reference

| HTTP | GCS Code | Meaning |
|------|----------|---------|
| `200` + `<ListBucketResult>` | — | **Public** — anonymous listing enabled |
| `403` | `AccessDenied` | Bucket exists, access denied |
| `403` | `UserProjectMissing` | Bucket exists — **Requester Pays** (existence confirmed) |
| `404` | `NoSuchBucket` | Bucket does not exist |

### Requester Pays (`[RP]`)

`403 UserProjectMissing` means the bucket has Requester Pays enabled — all requests must include a billing project. This confirms bucket existence without exposing data and is analogous to Azure's `409 PublicAccessNotPermitted`. Use `-auth` to follow up and confirm access level with real credentials.

## Write permission check (`-check-write`)

When `-check-write` is set, the tool tests anonymous write access on every confirmed bucket by sending:

```
PUT https://storage.googleapis.com/<bucket>/gcsl-writetest-<timestamp>.txt
Content-Type: text/plain
Body: security-research-write-test
```

| Response | Meaning |
|----------|---------|
| `200 OK` | **Write allowed** — the object was uploaded; a `DELETE` is immediately sent to clean up |
| `403` | Write denied (anonymous write not allowed) |

> **Impact**: Anonymous write in GCS allows uploading arbitrary files, defacement of apps hosted in the bucket (Firebase Hosting, App Engine static assets), and data injection into processing pipelines (Dataflow jobs, BigQuery transfers). Always report as critical severity.

## Firebase Storage (`-firebase`)

Firebase Storage buckets are standard GCS buckets. The default bucket name follows the Firebase Project ID:

| Pattern | Example |
|---------|---------|
| `<project-id>.appspot.com` | `myapp-prod.appspot.com` |
| `<project-id>.firebasestorage.app` | `myapp-prod.firebasestorage.app` |

With `-firebase`, each word in the wordlist automatically generates both variants — no separate wordlist needed.

**Common insecure Firebase Security Rules:**

```javascript
// CRITICAL: anyone can read and write
rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match /{allPaths=**} {
      allow read, write;
    }
  }
}
```

> Even with restrictive Security Rules, access via the GCS XML API (not the Firebase SDK) may bypass them — this tool probes directly through the GCS API.

**Finding Firebase Project IDs:**
- `google-services.json` and `GoogleService-Info.plist` bundled in APKs and IPAs
- Exposed in JavaScript bundles (`__FIREBASE_DEFAULTS__`, `firebaseConfig`)
- Google Play / App Store metadata, privacy policy pages

## Authenticated mode (`-auth`)

When `-auth` is set, the tool:

1. Checks that `gcloud` is in `PATH` (fails fast with install link if not found).
2. Runs `gcloud auth list` — if no active session exists, launches `gcloud auth login` interactively and waits for completion.
3. After confirming a bucket exists, runs:
   ```
   gcloud storage ls gs://<bucket> --limit 20
   ```
4. On success, lists up to 20 object keys.
5. On failure, extracts and displays the error from the CLI output.

**Credential setup:**

```bash
# User credentials (browser-based)
gcloud auth login
./gcsl -w wordlists/buckets.txt -auth -found

# Leaked service account key
export GOOGLE_APPLICATION_CREDENTIALS=/path/to/key.json
./gcsl -w wordlists/buckets.txt -auth -found

# Activate service account via gcloud
gcloud auth activate-service-account --key-file=key.json
./gcsl -w wordlists/buckets.txt -auth -found

# Application Default Credentials (GCE / Cloud Run / GKE)
# No extra setup — the VM's service account is detected automatically.
./gcsl -w wordlists/buckets.txt -auth -found
```

**Use cases:**
- Simulate an insider-threat scenario with valid GCP credentials
- Test access with a leaked service account key (`"type": "service_account"` JSON)
- Validate the blast radius of a compromised GCP identity
- Confirm access on Requester Pays buckets (where anonymous probes return `UserProjectMissing`)

> Use `-t 10` or lower when running with `-auth` to avoid spawning too many concurrent `gcloud` processes.

## Concurrency model

```
outer pool (-t threads)
  └─ per bucket: HTTP probe
       └─ if bucket exists:
            └─ if -check-write: PUT object → DELETE object
            └─ if -paths set:
                 inner pool (-path-threads per bucket)
                   └─ per path: GET prefix listing + HEAD object (parallel)
            └─ if -auth set:
                 gcloud storage ls (30 s timeout)
```

With `-t 30` and `-path-threads 20`, up to 30 buckets and 600 path requests may be in-flight simultaneously. Tune to target rate limits.

## Comparison with S3freak

| Aspect | S3freak | GCSleaks |
|--------|---------|----------|
| Endpoint | `<bucket>.s3.amazonaws.com` | `storage.googleapis.com/<bucket>` |
| Object count in listing | `<KeyCount>` field | Count `<Contents>` blocks |
| Private bucket | `403 AccessDenied` | `403 AccessDenied` |
| Explicit block | `403 AllAccessDisabled` | — (GCS uses `AccessDenied` for both) |
| Special existence signal | — | `403 UserProjectMissing` (Requester Pays) |
| Cross-region redirect | `301` → regional retry | Not applicable (GCS is global) |
| Auth CLI | `aws s3api list-objects-v2` | `gcloud storage ls gs://...` |
| Firebase support | — | `-firebase` flag built-in |

## Wordlist tips

### Bucket names (`-w`)
- Use `wordlists/buckets.txt` as a starting point — covers GCP-specific services, backups, data, DevOps, and more
- Target-specific with `-prefix`/`-suffix`: `acme-prod`, `acme-backup`, `acme-data-dev`
- Common GCP patterns: `<project>-<service>`, `<project>-<env>`, `<org>-artifacts`, `<org>-<region>`
- Project IDs often follow `<company>-<number>` or `<company>-<product>`

### Firebase (`-firebase`)
- Project IDs generally follow `<company>`, `<company>-<product>`, `<company>-<env>`
- Extract from mobile apps: `google-services.json` (Android), `GoogleService-Info.plist` (iOS)

### Paths (`-paths`)
- Use `wordlists/paths.txt` as a starting point — covers logs, backups, config, secrets, GCP-specific services, and more
- Add target-specific paths: app name, service name, team names, internal codenames

## Legal

This tool is intended for use on systems you own or have explicit written authorization to test. Unauthorized access to or enumeration of third-party GCS buckets may violate the Google Cloud Terms of Service, computer fraud laws, and bug bounty program rules of engagement. Always operate within the defined scope of your engagement.
