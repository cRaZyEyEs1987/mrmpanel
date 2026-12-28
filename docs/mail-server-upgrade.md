# Upgrading docker-mailserver

mrmpanel pins docker-mailserver 18.1.2. A panel upgrade (**Upgrade panel** on the
dashboard, or the install command) pulls the pinned version. The dashboard takes
a backup first; from the command line, run `sudo mrmpanel-backup` yourself.
**Apply OS updates** only updates host packages and leaves containers alone.

After a version change the installer checks that ports 25, 587 and 993 answer.
If they do not, it puts the previous image back.

Before pinning a newer major version:

1. Read the release notes of every major version up to the target.
2. On a test server, change the image tag in `compose/docker-compose.yml` and run
   the installer from the checkout.
3. Check: IMAP login, sending on port 587 with authentication, receiving from
   outside, DKIM signature, webmail login, adding and deleting a mailbox.
