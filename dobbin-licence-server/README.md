# DOBBIN Licence Server
Endpoints: GET /health, POST /activate {code,device_id}, POST /validate
Admin: python3 admin.py generate 10 | revoke CODE | reset CODE | list
Codes stored hashed (SHA-256), device ID hashed by app, no personal data.
## Hosting (permanent)
Deploy Dockerfile to Render/Railway/Fly.io/VPS with persistent disk mounted /data, set LICENCE_SECRET env to long random value, HTTPS provided by host. Then put that https URL in app activation screen (server field) / bake as default before selling.
Quick tunnels (cloudflared/ngrok) are temporary: URL changes, no uptime guarantee - testing only.
Local: python3 server.py (port 8765)
