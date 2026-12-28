# Deployment and storage

## Docker/VPS

Set `MONGO_URI` to a MongoDB replica set (transactions are required for auction wallet updates), and configure a strong `JWT_SECRET`, `ADMIN_USER`, and `ADMIN_PLAINTEXT_PIN`. Do not deploy with example values.

Persistent uploads are stored outside the public web root. The Docker image uses `/data/bgpl/uploads` for public player/team images and `/data/bgpl/private-uploads` for Aadhaar photos and payment proofs. Mount persistent host storage there:

```sh
docker run -p 5000:5000 --env-file .env -v /srv/bgpl-data:/data/bgpl bgpl
```

The local SSE transport is intended for one long-running server process. For multiple application replicas, set `AUCTION_SSE_ENABLED=false` and use the polling transport until a shared event broker is configured.

## AWS S3 or Cloudflare R2

Set `OBJECT_STORAGE=s3` and configure a private bucket with `S3_BUCKET`, `S3_REGION`, `S3_ACCESS_KEY_ID`, and `S3_SECRET_ACCESS_KEY`. For R2, set `S3_ENDPOINT` to the account's R2 S3 endpoint and `S3_REGION=auto`. Keep the bucket private; the application proxies public images and checks admin or short-lived profile authorization before serving sensitive documents. Do not expose bucket credentials in frontend code.

Vercel deployments require S3/R2 because function filesystems are temporary. Set `AUCTION_SSE_ENABLED=false` there; the projector and overlay will use the live-state polling endpoint. Local disk mode is for a persistent VPS/Docker volume.

Existing Aadhaar/payment files under `public/uploads` are moved to private local storage on startup or migrated into the configured object bucket. Back up the database and upload directories before deployment.

## Live match scoring and stream graphics

From the admin dashboard, schedule a match with 1–50 overs per innings, then open **Live Match Scorer**. The scorer supports toss details, registered players assigned to each team plus manually entered guest players, ball-by-ball batter runs and extras, wickets, batter/bowler figures, undo, innings completion, and a published match result. MongoDB is the source of truth; each score change is saved before it is broadcast.

Share `/live-score` for the public scoreboard. Add `/match-overlay?match=<match-id>&layout=lower-third&theme=blue` as a transparent browser source in OBS, vMix, or similar software. Overlay layouts are `lower-third`, `compact`, and `full`; themes are `blue`, `gold`, `green`, and `purple`. The match ID can be omitted to attach to the current live match, if one exists.

Live score changes use SSE with a periodic HTTP refresh as a safety net. As with the auction stream, SSE broadcasts are process-local; the refresh keeps displays eventually current across application workers, while a shared event broker is recommended for multi-instance deployments.
