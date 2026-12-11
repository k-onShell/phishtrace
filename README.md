# PhishTrace

Analyzes raw email files for signs of phishing and explains its score. Written
in Perl using only core modules. It works offline and never opens a link.

## Checks

- SPF, DKIM and DMARC failures
- Display names that show a different address
- `Reply-To` and `Return-Path` mismatches
- Links whose text shows one site but open another
- IP addresses, punycode, hidden hosts and shorteners in links
- Dangerous attachments, including double extensions such as `.pdf.js`

## Usage

Requires Perl 5.14 or later.

```sh
perl bin/phishtrace.pl message.eml
perl bin/phishtrace.pl --json --threshold 30 mail/*.eml
```

Output for the included sample (shortened):

```
samples/phishing.eml: high risk (score 100/100)
  +40  Attachment hides its real type: statement.pdf.js
  +35  A link shows www.bank.example but opens 192.0.2.15
  +30  DMARC result is fail
```

Exit codes: `0` below the threshold, `1` at or above it, `2` error.

## Design notes

Only the topmost `Authentication-Results` header is trusted. Senders can add
their own below it, so reading the others would let an attacker claim a pass.

## Limitations

- The score is a heuristic. A low score does not prove that a mail is safe.
- Registrable domains are approximated without the Public Suffix List
- Attachments are judged by name, not by content

## Tests

```sh
perl t/phishtrace.t
```

All samples are made up and use reserved domains and addresses.

## License

MIT
