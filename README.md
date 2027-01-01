# میک‌بک

A single-administrator dashboard for RouterOS 7 backups. It stores an encrypted binary backup and a text export on each router. The app must be running at the scheduled minute; missed runs are skipped. The default retention is seven complete sets; only files created by this application for that device are eligible for deletion. Text exports can contain sensitive configuration and are not encrypted by this application.

## Local setup

Install Docker and Docker Compose. Create `.env` with the values below, replacing every secret. Generate an encryption key with `docker run --rm python:3.11-slim sh -c "pip install -q cryptography && python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'"`. Keep this key safe and stable: losing it makes stored router credentials unrecoverable. Use a long random database password containing only URL-safe letters and digits, and an administrator password of at least 16 characters.

```env
POSTGRES_PASSWORD=replace_with_long_random_alphanumeric_value
ADMIN_PASSWORD=replace_with_long_random_password
ENCRYPTION_KEY=replace_with_fernet_key
APP_ORIGIN=http://localhost:8080
COOKIE_SECURE=false
```

Place the CA certificate that signs the routers' HTTPS certificates in `router-ca.pem` at the repository root. Each router must have RouterOS 7 REST API (`www-ssl`) enabled and a valid certificate whose hostname matches the address entered in the app; configure a restricted router account with permissions sufficient for backup, export, listing and deleting files. Never disable TLS verification. Start with `docker compose up --build` and open http://localhost:8080. The database persists in the `postgres_data` volume; back it up along with the encryption key. The application listens on loopback only; for remote access use a properly configured HTTPS reverse proxy, set `APP_ORIGIN` to its exact external origin and `COOKIE_SECURE=true`.

The scheduler is designed for a single backend process and does not coordinate multiple replicas. File creation and retention depend on RouterOS behavior and should be verified on a test router before production use. Failed or incomplete sets are not automatically deleted; check router storage and history regularly. Sessions are held in memory and are cleared on restart. Deleting a device does not delete its router files. Device settings can be edited; leave a password field blank to retain its existing value.
