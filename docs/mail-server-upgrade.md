# Upgrading docker-mailserver

mrmpanel pins docker-mailserver 15.1.0. Newer major releases exist and are not a
drop-in change, so this is a planned upgrade, not part of a normal release.

Until then `ENABLE_QUOTAS=0` is set, which works around the alias login problem.

1. Read the release notes of every major version between 15 and the target.
2. Take `mrmpanel-backup`, and copy `/var/lib/mrmpanel/mail` and each
   `/home/<user>/<address>/maildir` elsewhere.
3. On a test server, change the image tag in `compose/docker-compose.yml`, then
   `docker compose --profile mail up -d mail`.
4. Check: IMAP login, sending on port 587 with authentication, receiving from
   outside, DKIM signature, webmail login, adding and deleting a mailbox.
5. Keep the old tag to roll back to until a week of mail has flowed.
