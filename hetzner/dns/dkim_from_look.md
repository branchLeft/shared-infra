# dkim_from_look.py

Cuts the DKIM TXT record of the mail host's signing key out of a plan's log, so
nobody copies the public key by hand.

The look (see `ansible/roles/pull_trigger`) prints the public key of the mail
host's DKIM key as one line:

    look issue=6003 name=mx1-sites-dkim kind=ssh_public_key result=ssh-rsa <base64>

This program reads that log on stdin and never touches the network, a secret
or a file other than the zone file.

    dkim_from_look.py record < LOG   # print the zone file entry for the key
    dkim_from_look.py check  < LOG   # compare it with publicpress.co.uk.json

The record is `bl._domainkey.sites`, TXT, TTL 3600. Its value is
`v=DKIM1; k=rsa; h=sha256; p=<base64>`, the whole text cut into quoted strings
of at most 255 characters, in the form the zone's own `bl._domainkey` record has.
The base64 is the SubjectPublicKeyInfo DER of the key. For RSA 2048 with
exponent 65537 that DER is 294 bytes with one fixed layout, so the program
builds it from fixed bytes and the 256-byte modulus, and refuses any other key.

Exit codes: 0 the record is the same as the zone file's (`check`) or the record
was printed (`record`); 1 the zone file's record differs; 2 refused, with the
reason in words and nothing of the input echoed (no line, lines that differ,
a result that is not an ssh-rsa key, a key that is not RSA 2048 with
exponent 65537, or a key that is malformed); 3 the zone file has no record yet.

Exit 3 is the state today: the zone file does not hold `bl._domainkey.sites`,
and this program changes nothing in it.

Needs nothing outside the standard library. `test_dkim_from_look.py` makes its
keys at run time with `openssl` and `ssh-keygen`, and checks the conversion
against both in each direction.
