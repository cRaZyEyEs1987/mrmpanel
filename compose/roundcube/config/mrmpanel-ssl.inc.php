<?php
// mrmpanel: Roundcube talks to docker-mailserver over the private container
// network. The certificate there is for the public hostname (or the temporary
// self-signed one before the first real cert syncs) — neither matches the
// internal service name, and neither needs to: this network segment is
// operator-controlled end to end. Disable peer verification for both IMAP
// and SMTP so webmail does not depend on the state of the public TLS chain.
$config['imap_conn_options'] = [
    'ssl' => [
        'verify_peer' => false,
        'verify_peer_name' => false,
        'allow_self_signed' => true,
    ],
];
$config['smtp_conn_options'] = [
    'ssl' => [
        'verify_peer' => false,
        'verify_peer_name' => false,
        'allow_self_signed' => true,
    ],
];
