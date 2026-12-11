package PhishTrace;

use strict;
use warnings;
use Encode qw(decode);
use Exporter qw(import);
use MIME::Base64 qw(decode_base64);
use MIME::QuotedPrint qw(decode_qp);

our $VERSION   = '1.0.0';
our @EXPORT_OK = qw(parse_message analyze url_host org_domain);

my $MAX_DEPTH = 10;    # nested multipart levels

my %SHORTENER = map { $_ => 1 } qw(bit.ly tinyurl.com t.co goo.gl is.gd ow.ly cutt.ly rebrand.ly);

my $RISKY_EXTENSION = qr/\.(?:exe|scr|js|jse|vbs|vbe|wsf|hta|bat|cmd|ps1|lnk|iso|img|jar|msi|docm|xlsm|one)$/i;

# Parses raw message text into { headers => [[name, value], ...], parts => [...] }.
sub parse_message {
    my ($raw) = @_;
    $raw =~ s/\r\n/\n/g;
    my ($headers, $body) = _split_entity($raw);
    my @parts;
    _collect_parts($headers, $body, \@parts, 0);
    return { headers => $headers, parts => \@parts };
}

sub _split_entity {
    my ($text) = @_;
    my ($head, $body) = split /\n\n/, $text, 2;
    $head = '' unless defined $head;
    $head =~ s/\n[ \t]+/ /g;    # unfold continued lines
    my @headers;
    for my $line (split /\n/, $head) {
        push @headers, [lc $1, $2] if $line =~ /^([!-9;-~]+):\s*(.*?)\s*$/;
    }
    return (\@headers, defined $body ? $body : '');
}

sub _header {
    my ($headers, $name) = @_;
    for my $header (@$headers) { return $header->[1] if $header->[0] eq $name }
    return '';
}

sub _parameter {
    my ($value, $name) = @_;
    return $1 if $value =~ /;\s*\Q$name\E\s*=\s*"([^"]*)"/i;
    return $1 if $value =~ /;\s*\Q$name\E\s*=\s*([^\s;"]+)/i;
    return '';
}

sub _collect_parts {
    my ($headers, $body, $parts, $depth) = @_;
    my $type     = _header($headers, 'content-type') || 'text/plain';
    my $boundary = _parameter($type, 'boundary');

    if ($type =~ m{^multipart/}i && $boundary ne '' && $depth < $MAX_DEPTH) {
        my @sections = split /^--\Q$boundary\E(?:--)?[ \t]*$/m, $body;
        shift @sections;    # preamble
        for my $section (@sections) {
            $section =~ s/^\n//;
            next unless $section =~ /\S/;
            _collect_parts(_split_entity($section), $parts, $depth + 1);
        }
        return;
    }

    my $encoding = lc _header($headers, 'content-transfer-encoding');
    $body = decode_base64($body) if $encoding eq 'base64';
    $body = decode_qp($body)     if $encoding eq 'quoted-printable';
    my ($mime) = $type =~ m{^\s*([^;\s]+)};
    my $filename = _parameter(_header($headers, 'content-disposition'), 'filename') || _parameter($type, 'name');
    push @$parts, { type => lc($mime || 'text/plain'), filename => _decode_words($filename), body => $body };
    return;
}

# Decodes RFC 2047 words such as =?UTF-8?B?...?=
sub _decode_words {
    my ($text) = @_;
    my $decoded = eval { decode('MIME-Header', $text) };
    return defined $decoded ? $decoded : $text;
}

# Host of an HTTP(S) URL, without user info or port.
sub url_host {
    my ($url) = @_;
    return '' unless $url =~ m{^\s*https?://([^/?#\s\\]+)}i;
    my $authority = $1;
    $authority =~ s/.*@//;
    $authority =~ s/:\d*$//;
    $authority =~ s/\.$//;
    return lc $authority;
}

# Approximates the registrable domain without the Public Suffix List.
sub org_domain {
    my ($host) = @_;
    my @labels = split /\./, lc $host;
    return lc $host if @labels < 3 || $host =~ /^[\d.]+$/;
    my $keep = $labels[-2] =~ /^(?:co|com|net|org|gov|edu|ac)$/ && length $labels[-1] == 2 ? 3 : 2;
    return join '.', @labels[-$keep .. -1];
}

sub _address_domain {
    my ($value) = @_;
    # Use the last bracketed address: a display name can contain a fake one.
    my ($address) = $value =~ /<([^<>]*)>[^<>]*$/;
    $address = $value unless defined $address;
    return $address =~ /@([A-Za-z0-9.-]+)\s*$/ ? lc $1 : '';
}

# Returns { score, verdict, findings => [{ id, points, message }] }.
sub analyze {
    my ($message) = @_;
    my ($headers, @findings, %seen) = ($message->{headers});
    my $add = sub {
        my ($id, $points, $text) = @_;
        return if $seen{"$id\0$text"}++;
        push @findings, { id => $id, points => $points, message => $text };
    };

    _check_sender($headers, $add);
    _check_authentication($headers, $add);
    for my $part (@{ $message->{parts} }) {
        _check_attachment($part->{filename}, $add) if $part->{filename} ne '';
        _check_html($part->{body}, $add) if $part->{type} eq 'text/html';
        if ($part->{type} =~ m{^text/}) {
            _check_url($_, $add) for $part->{body} =~ m{(https?://[^\s"'<>)\]]+)}gi;
        }
    }

    # Each kind of finding counts once, so a long mail is not penalised for
    # repeating the same harmless pattern.
    my %points;
    for my $finding (@findings) {
        my $id = $finding->{id};
        $points{$id} = $finding->{points} if !defined $points{$id} || $finding->{points} > $points{$id};
    }
    my $score = 0;
    $score += $_ for values %points;
    $score = 100 if $score > 100;
    my $verdict = $score >= 50 ? 'high risk' : $score >= 20 ? 'suspicious' : 'low risk';
    return { score => $score, verdict => $verdict, findings => \@findings };
}

sub _check_sender {
    my ($headers, $add) = @_;
    my $from        = _decode_words(_header($headers, 'from'));
    my $from_domain = _address_domain($from);
    if ($from_domain eq '') {
        $add->('from-missing', 20, 'The From header has no valid address');
        return;
    }
    $add->('punycode', 20, "Sender domain uses punycode: $from_domain") if $from_domain =~ /(?:^|\.)xn--/;

    my ($display) = $from =~ /^(.*)<[^<>]*>[^<>]*$/;
    if (defined $display && $display =~ /@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/ && org_domain($1) ne org_domain($from_domain)) {
        $add->('display-name-spoof', 30, "The display name shows $1 but the mail is from $from_domain");
    }
    my $reply_domain = _address_domain(_header($headers, 'reply-to'));
    if ($reply_domain ne '' && org_domain($reply_domain) ne org_domain($from_domain)) {
        $add->('reply-to-mismatch', 15, "Replies go to $reply_domain, not $from_domain");
    }
    # Low weight: mailing services legitimately use their own bounce domain.
    my $return_domain = _address_domain(_header($headers, 'return-path'));
    if ($return_domain ne '' && org_domain($return_domain) ne org_domain($from_domain)) {
        $add->('return-path-mismatch', 5, "Bounces go to $return_domain, not $from_domain");
    }
    return;
}

sub _check_authentication {
    my ($headers, $add) = @_;
    # Only the topmost header is used. Lower ones may be forged by the sender.
    my $results = _header($headers, 'authentication-results');
    if ($results eq '') {
        $add->('auth-missing', 5, 'No Authentication-Results header, so the sender is unverified');
        return;
    }
    my %weight = (spf => 10, dkim => 15, dmarc => 30);
    for my $method (sort keys %weight) {
        my ($result) = $results =~ /\b$method\s*=\s*([a-z]+)/i;
        next unless defined $result && $result =~ /^(?:fail|softfail|permerror)$/i;
        $add->("$method-fail", $weight{$method}, uc($method) . " result is \L$result");
    }
    return;
}

sub _check_attachment {
    my ($name, $add) = @_;
    if ($name =~ /\.(?:pdf|docx?|xlsx?|jpe?g|png|txt)\s*\.[a-z0-9]{2,4}$/i && $name =~ $RISKY_EXTENSION) {
        $add->('double-extension', 40, "Attachment hides its real type: $name");
    }
    elsif ($name =~ $RISKY_EXTENSION) {
        $add->('risky-attachment', 30, "Attachment type can run code: $name");
    }
    return;
}

sub _check_html {
    my ($html, $add) = @_;
    $add->('html-form', 20, 'The mail contains a form') if $html =~ /<form\b/i;
    while ($html =~ m{<a\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')[^>]*>(.*?)</a>}gis) {
        my ($target, $text) = (defined $1 ? $1 : $2, $3);
        $text =~ s/<[^>]*>//g;
        my $host = url_host($target);
        my ($shown) = $text =~ m{^\s*(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/?#:]\S*)?\s*$}i;
        if ($host ne '' && defined $shown && org_domain($shown) ne org_domain($host)) {
            $add->('link-mismatch', 35, "A link shows $shown but opens $host");
        }
    }
    return;
}

sub _check_url {
    my ($url, $add) = @_;
    my $host = url_host($url);
    return if $host eq '';
    $add->('ip-url', 25, "A link uses an IP address: $host") if $host =~ /^\d{1,3}(?:\.\d{1,3}){3}$/;
    $add->('punycode', 20, "A link uses punycode: $host")    if $host =~ /(?:^|\.)xn--/;
    $add->('url-userinfo', 30, "A link hides its host behind an \@ sign: $host") if $url =~ m{^https?://[^/?#]*@}i;
    $add->('shortener', 10, "A link uses a URL shortener: $host") if $SHORTENER{$host};
    return;
}

1;
