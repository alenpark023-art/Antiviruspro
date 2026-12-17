# Antivirus PRO V2 — WhatsApp Cloud API bot

## Files
- `app.py`: Flask webhook and bot logic
- `requirements.txt`: Python dependencies
- `render.yaml`: Render Blueprint configuration

## Render environment variables
Set these in Render Dashboard → your service → Environment:
- `WA_ACCESS_TOKEN`: Meta WhatsApp Cloud API access token
- `WA_PHONE_NUMBER_ID`: WhatsApp Phone Number ID (not the visible phone number)
- `WA_VERIFY_TOKEN`: a long random string you create; use the same value in Meta webhook setup
- `WA_APP_SECRET`: Meta App Secret from App settings → Basic
- `ADMIN_NUMBER`: admin WhatsApp number in digits only, including country code, e.g. 9198XXXXXXXX
- `GRAPH_API_VERSION`: optional; default is `v26.0`

Never put real tokens or secrets in GitHub or this README.

## Deploy
1. Push these files to a GitHub repository.
2. In Render, create a Blueprint or Web Service from that repository.
3. Build command: `pip install -r requirements.txt`
4. Start command: `gunicorn app:app --workers 1 --threads 4 --timeout 60`
5. Add the environment variables above.
6. Test `https://YOUR-RENDER-DOMAIN/health`.
7. In Meta Webhooks, set callback URL to `https://YOUR-RENDER-DOMAIN/webhook`, enter the same `WA_VERIFY_TOKEN`, verify, and subscribe to the `messages` field.

## Important limitations
This is a basic rule-based link/message checker, not a malware scanner or threat-intelligence service. It does not download or open submitted links. The SQLite deduplication database is on Render's temporary filesystem; for durable deduplication across deploys/restarts, use a persistent database. Follow WhatsApp Business Platform policies and messaging-window/template requirements.
