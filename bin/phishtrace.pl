#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($Bin);
use lib "$Bin/../lib";
use Getopt::Long qw(GetOptions);
use JSON::PP;
use PhishTrace qw(parse_message analyze);

my $usage = <<'END';
Usage: phishtrace.pl [--json] [--threshold N] FILE.eml ...

  --json          Print one JSON object per message
  --threshold N   Exit 1 when a message scores at least N (default: 50)
  --help          Show this help

Use - to read a message from standard input. Links are never opened.
Exit codes: 0 below threshold, 1 at or above it, 2 error
END

my ($json, $threshold, $help) = (0, 50, 0);
GetOptions('json' => \$json, 'threshold=i' => \$threshold, 'help' => \$help) or do { print STDERR $usage; exit 2 };
if ($help) { print $usage; exit 0 }
if (!@ARGV) { print STDERR $usage; exit 2 }

binmode STDOUT, ':encoding(UTF-8)';
my $exit    = 0;
my $encoder = JSON::PP->new->canonical;

for my $file (@ARGV) {
    my $handle;
    if ($file eq '-') { $handle = \*STDIN; binmode $handle }
    elsif (!open $handle, '<:raw', $file) {
        print STDERR "phishtrace: $file: $!\n";
        $exit = 2;
        next;
    }
    my $raw    = do { local $/; <$handle> };
    my $result = analyze(parse_message(defined $raw ? $raw : ''));
    $exit = 1 if $result->{score} >= $threshold && $exit != 2;

    if ($json) {
        print $encoder->encode({ file => $file, %$result }), "\n";
        next;
    }
    print "$file: $result->{verdict} (score $result->{score}/100)\n";
    for my $finding (sort { $b->{points} <=> $a->{points} } @{ $result->{findings} }) {
        # Strip control characters so a message cannot send terminal escapes.
        (my $text = $finding->{message}) =~ s/[[:cntrl:]]/?/g;
        printf "  %+3d  %s\n", $finding->{points}, $text;
    }
}
exit $exit;
