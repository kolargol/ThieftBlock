use strict;
use warnings;
use FindBin qw($Bin);

my ($version, $base_url) = @ARGV;
die "Invalid website version\n" unless defined $version && $version =~ /^\d+\.\d+\.\d+(?:-[\w.-]+)?$/;
my $release = qr/\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?/;
my $dmg = "ThieftBlock-$version-macOS.dmg";
my %updates;

for my $file (qw(index.html app.js)) {
    my $path = "$Bin/../docs/$file";
    open my $input, '<', $path or die "Cannot read $path: $!\n";
    local $/;
    my $original = <$input>;
    close $input;
    my $text = $original;
    if ($file eq 'index.html') {
        $text =~ s{(https://[^\s"'<>]+/)ThieftBlock-$release-macOS\.dmg}{($base_url ? "$base_url/" : $1) . $dmg}ge
            or die "No website download links found in $path\n";
    }
    $text =~ s{ThieftBlock-$release-macOS\.dmg}{$dmg}g
        or die "No DMG filenames found in $path\n";
    $text =~ s{\bv$release(?=\s*(?:\xC2\xB7\s*macOS|DMG|["'<]))}{v$version}g
        or die "No version labels found in $path\n";
    $updates{$path} = $text if $text ne $original;
}

for my $path (sort keys %updates) {
    open my $output, '>', $path or die "Cannot write $path: $!\n";
    print {$output} $updates{$path} or die "Cannot write $path: $!\n";
    close $output or die "Cannot close $path: $!\n";
}
print "==> Website download links synchronized to v$version\n";
