use strict;
use warnings;
use FindBin qw($Bin);
use lib "$Bin/../lib";
use Test::More;
use PhishTrace qw(parse_message analyze url_host org_domain);

sub read_file {
    my ($path) = @_;
    open my $handle, '<:raw', $path or die "$path: $!";
    local $/;
    return <$handle>;
}
sub ids_of { return { map { $_->{id} => 1 } @{ analyze(parse_message($_[0]))->{findings} } } }

my $bad = analyze(parse_message(read_file("$Bin/../samples/phishing.eml")));
is $bad->{verdict}, 'high risk', 'phishing sample is high risk';
my %found = map { $_->{id} => 1 } @{ $bad->{findings} };
ok $found{$_}, "phishing sample: $_"
    for qw(display-name-spoof reply-to-mismatch dmarc-fail spf-fail link-mismatch ip-url double-extension);

my $good = analyze(parse_message(read_file("$Bin/../samples/legitimate.eml")));
is $good->{score}, 0, 'legitimate sample has no findings';

(my $crlf = read_file("$Bin/../samples/phishing.eml")) =~ s/\r?\n/\r\n/g;
is analyze(parse_message($crlf))->{score}, $bad->{score}, 'CRLF messages parse the same way';

is url_host('https://bank.example@evil.example:8080/x'), 'evil.example', 'user info and port are removed';
is url_host('ftp://example.org/'), '', 'other schemes are ignored';
is org_domain('a.b.example.co.uk'), 'example.co.uk', 'two-level suffix';
is org_domain('mail.example.com'), 'example.com', 'one-level suffix';

my $forged = "Authentication-Results: mx; dmarc=fail\nAuthentication-Results: fake; dmarc=pass\nFrom: a\@example.org\n\nhi";
ok ids_of($forged)->{'dmarc-fail'}, 'only the topmost authentication header is trusted';

ok ids_of("From: a\@example.org\n\nhttps://bank.example\@evil.example/")->{'url-userinfo'}, 'user info in a link';
ok ids_of("Subject: x\n\nhello")->{'from-missing'}, 'missing sender';
ok analyze(parse_message('')), 'empty input does not crash';

done_testing;
