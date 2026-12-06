# Portfolio with private admin (GitHub + Netlify)

1. Put ALL these files in a GitHub repo (index.html must be at the top level, with the netlify folder next to it).
2. Netlify: Add new project > Import an existing project > GitHub. Build command: empty. Publish directory: .
3. Netlify > Project configuration > Environment variables (Keys and secrets), add:
   - ADMIN_PASSWORD  (8+ characters)
   - ADMIN_SECRET    (any long random text)
4. Redeploy (commit any small change on GitHub).
5. Check https://YOUR-SITE.netlify.app/api/site/health  -> {"ok":true,"adminPasswordOk":true}
6. Sign in with the tiny "admin" text at the very bottom of the page (or add #admin to the address).
