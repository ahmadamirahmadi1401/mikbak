# Windows local setup (PowerShell)

Install and start a Docker-compatible engine and Docker Compose. In PowerShell, change to the project directory:

```powershell
Set-Location 'C:\github-project\mikbak'
```

Obtain the PEM-encoded CA certificate that signed the HTTPS certificates on your routers from your trusted administrator or CA. Copy it into the project; replace the example source path with your actual CA file. This is a CA certificate, not a private key. The router certificate must be valid for the hostname or IP entered in the app, and RouterOS 7 `www-ssl` must be enabled.

```powershell
Copy-Item -LiteralPath 'C:\path\to\trusted-router-ca.pem' -Destination '.\router-ca.pem'
```

Create secrets once. The command refuses to overwrite an existing `.env`; keep this file and the encryption key secure, and back up the key separately. Losing the key makes stored device passwords unreadable. The generated administrator password is in the `.env` file.

```powershell
if (Test-Path -LiteralPath '.\.env') { throw '.env already exists; preserve the existing secrets.' }
function New-SecretBytes([int]$Length) {
    $bytes = New-Object byte[] $Length
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return ,$bytes
}
$dbPassword = -join ((New-SecretBytes 32) | ForEach-Object { $_.ToString('x2') })
$adminPassword = -join ((New-SecretBytes 32) | ForEach-Object { $_.ToString('x2') })
$key = [Convert]::ToBase64String((New-SecretBytes 32)).Replace('+','-').Replace('/','_')
@(
    "POSTGRES_PASSWORD=$dbPassword"
    "ADMIN_PASSWORD=$adminPassword"
    "ENCRYPTION_KEY=$key"
    'APP_ORIGIN=http://localhost:8080'
    'COOKIE_SECURE=false'
) | Set-Content -LiteralPath '.\.env' -Encoding Ascii
```

Check that these names are not already set in your shell: Compose environment variables take precedence over `.env`. If set, remove them from this PowerShell session before running Compose, without changing system-wide settings:

```powershell
Remove-Item Env:POSTGRES_PASSWORD, Env:ADMIN_PASSWORD, Env:ENCRYPTION_KEY, Env:APP_ORIGIN, Env:COOKIE_SECURE -ErrorAction SilentlyContinue
docker compose up --build -d
docker compose ps
Start-Process 'http://localhost:8080'
```

To view the administrator password locally, open `.env` in a private editor; do not share its contents. Stop the application with `docker compose stop`; do not use `down -v` if you want to retain the database. The database is in the Compose `postgres_data` volume. For remote use, provide an HTTPS reverse proxy and set `APP_ORIGIN` to the exact external origin and `COOKIE_SECURE=true`.

The configured image is `postgres:16-alpine`. If its download fails with a proxy connection error, restore the Docker engine's configured network/proxy connectivity and retry `docker compose up --build -d`; avoid substituting a different PostgreSQL major version against existing data. The scheduler runs only while the app runs and skips missed slots. Text exports on the router are not encrypted by the app, and live RouterOS backup and retention behavior still needs verification on a test router.
