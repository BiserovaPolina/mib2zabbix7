#!/usr/bin/env perl

=pod

=head1 NAME

mib2zabbix_zbx7_fixed.pl - SNMP MIB to Zabbix 7.x template JSON

=head1 SYNOPSIS

  perl mib2zabbix_zbx7_fixed.pl -o <OID|MODULE::label> -f template.json [OPTIONS]

=head1 DESCRIPTION

Generates a Zabbix 7.x importable JSON template from loaded Net-SNMP MIBs.
Scalar OIDs are generated as ordinary SNMP_AGENT items.
SNMP tables are generated as:

  SNMP_AGENT master item with walk[entryOID]
  DEPENDENT discovery rule with SNMP_WALK_TO_JSON preprocessing
  DEPENDENT item prototypes with SNMP_WALK_VALUE preprocessing

This avoids the old discovery[macro,oid,...] method and avoids XML::Simple
hash/array/key serialization problems.

=cut

use strict;
use warnings;

use Cwd 'abs_path';
use Date::Format;
use Digest::MD5 qw(md5_hex);
use Encode qw(decode encode);
use File::Basename;
use File::Temp qw(tempdir);
use Getopt::Long;
use JSON::PP;
use Pod::Usage;
use SNMP;

my %VALUE_TYPE = (
    BITS       => 'TEXT',
    COUNTER    => 'UNSIGNED',
    COUNTER32  => 'UNSIGNED',
    COUNTER64  => 'UNSIGNED',
    GAUGE      => 'UNSIGNED',
    GAUGE32    => 'UNSIGNED',
    INTEGER    => 'FLOAT',
    INTEGER32  => 'FLOAT',
    IPADDR     => 'TEXT',
    NETADDR    => 'TEXT',
    NETADDDR   => 'TEXT',
    OBJECTID   => 'TEXT',
    OCTETSTR   => 'TEXT',
    OPAQUE     => 'TEXT',
    TICKS      => 'UNSIGNED',
    UNSIGNED32 => 'UNSIGNED',
);

my %opts = (
    delay        => '1m',
    disc_delay   => '1h',
    enableitems  => 0,
    group        => 'Templates',
    history      => '7d',
    trends       => '365d',
    oid          => '.1',
    snmpcomm     => 'public',
    snmpport     => 161,
    snmpver      => 2,
    v3auth_level => 'noAuthNoPriv',
    v3context    => '',
    v3user       => '',
    v3auth_protocol => 'MD5',
    v3auth_pass  => '',
    v3sec_protocol => 'DES',
    v3sec_pass   => '',
    format       => 'json',
    mib_file     => '',
);

my $cmd = basename($0) . ' ' . join(' ', @ARGV);

Getopt::Long::Configure('posix_default', 'bundling');
GetOptions(
    'f|filename=s'      => \$opts{filename},
    'N|name=s'          => \$opts{name},
    'G|group=s'         => \$opts{group},
    'o|oid=s'           => \$opts{oid},
    'e|enable-items'    => \$opts{enableitems},
    'v|snmpver=i'       => \$opts{snmpver},
    'p|port=i'          => \$opts{snmpport},
    'c|community=s'     => \$opts{snmpcomm},
    'L|level=s'         => \$opts{v3auth_level},
    'n|context=s'       => \$opts{v3context},
    'u|username=s'      => \$opts{v3user},
    'a|auth=s'          => \$opts{v3auth_protocol},
    'A|authpass=s'      => \$opts{v3auth_pass},
    'x|privacy=s'       => \$opts{v3sec_protocol},
    'X|privpass=s'      => \$opts{v3sec_pass},
    'check-delay=s'     => \$opts{delay},
    'disc-delay=s'      => \$opts{disc_delay},
    'history=s'         => \$opts{history},
    'trends=s'          => \$opts{trends},
    'format=s'          => \$opts{format},
    'mib-file=s'        => \$opts{mib_file},
    'h|help'            => \$opts{help},
) or pod2usage(2);

pod2usage({ -exitval => 0, -verbose => 2 }) if $opts{help};

die "Only JSON output is supported in this fixed Zabbix 7.x version. Use --format json.\n"
    if lc($opts{format}) ne 'json';

die "Unsupported SNMP version '$opts{snmpver}'. Use 1, 2, or 3.\n"
    unless $opts{snmpver} =~ /^[123]$/;


sub prepare_mib_file {
    my ($path) = @_;
    return unless defined $path && $path ne '';
    die "MIB file '$path' not found.\n" unless -f $path;

    open my $in, '<:encoding(UTF-8)', $path or die "Cannot read MIB file $path: $!\n";
    my @lines = <$in>;
    close $in;

    my $module = 'CUSTOM-MIB';
    foreach my $line (@lines) {
        if ($line =~ /^\s*([A-Za-z][A-Za-z0-9-]*)\s+DEFINITIONS\s*::=\s*BEGIN\b/) {
            $module = $1;
            last;
        }
    }

    my $tmpdir = tempdir('mib2zabbix7-XXXXXX', TMPDIR => 1, CLEANUP => 1);
    my $tmpfile = "$tmpdir/$module.txt";
    open my $out, '>:encoding(UTF-8)', $tmpfile or die "Cannot write temporary MIB file $tmpfile: $!\n";

    foreach my $line (@lines) {
        # Some vendor MIBs contain visual separator lines made only of dashes.
        # In ASN.1 comments start with two dashes, so a bare line of 5+ dashes
        # can break Net-SNMP parsing. Do not change the source file; only feed
        # a temporary sanitized copy to Net-SNMP.
        if ($line =~ /^\s*-{5,}\s*$/) {
            $line =~ s/^(\s*)-+\s*$/$1-- ----------------------------------------\n/;
        }
        print {$out} $line;
    }
    close $out;

    my $old_mibdirs = $ENV{MIBDIRS} || '';
    $ENV{MIBDIRS} = $old_mibdirs eq '' ? $tmpdir : "$tmpdir:$old_mibdirs";

    my $old_mibs = $ENV{MIBS} || '';
    if ($old_mibs eq '' || $old_mibs eq 'ALL') {
        $ENV{MIBS} = "+$module";
    }
    elsif ($old_mibs !~ /(?:^|[,:])\+?\Q$module\E(?:$|[,:])/) {
        $ENV{MIBS} = "+$module:$old_mibs";
    }

    return ($tmpdir, $module, $tmpfile);
}

sub access_is {
    my ($node, @wanted) = @_;
    my $access = $node->{access} || '';
    $access =~ s/[^A-Za-z0-9]//g;
    $access = lc $access;
    foreach my $w (@wanted) {
        $w =~ s/[^A-Za-z0-9]//g;
        return 1 if $access eq lc($w);
    }
    return 0;
}

sub clean_str {
    my ($s) = @_;
    return '' unless defined $s;
    my $decoded = decode('UTF-8', $s, Encode::FB_DEFAULT);
    my $encoded = encode('UTF-8', $decoded, Encode::FB_DEFAULT);
    $encoded =~ s/\r\n/\n/g;
    $encoded =~ s/^\s+|\s+$//g;
    $encoded =~ s/[ \t]{2,}/ /g;
    return $encoded;
}

sub zbx_key_safe {
    my ($s) = @_;
    $s = '' unless defined $s;
    $s =~ s/[^A-Za-z0-9_.\[\],{}#:-]/_/g;
    $s =~ s/_+/_/g;
    $s =~ s/^_+|_+$//g;
    return $s || 'item';
}

sub uuid_for {
    my ($kind, @parts) = @_;
    return substr(md5_hex(join('|', 'mib2zabbix7', $kind, @parts)), 0, 32);
}

sub oid_path {
    my ($node) = @_;
    my @parts;
    while ($node) {
        unshift @parts, $node->{label} if defined $node->{label} && $node->{label} ne '';
        $node = $node->{parent};
    }
    return join('.', @parts);
}

sub snmp_walk_format_for_node {
    my ($node) = @_;
    return '3' if defined($node->{type}) && $node->{type} eq 'BITS';
    return '0';
}

sub value_type_for_node {
    my ($node) = @_;
    return 'TEXT' unless defined $node->{type};
    return $VALUE_TYPE{ $node->{type} } || 'TEXT';
}

sub is_counter_type {
    my ($node) = @_;
    return 0 unless defined $node->{type};
    return $node->{type} eq 'COUNTER' || $node->{type} eq 'COUNTER32' || $node->{type} eq 'COUNTER64';
}

sub normalize_units_and_preproc {
    my ($node, $item) = @_;
    my @pre;

    if (defined $node->{units} && $node->{units} ne '') {
        my $u = $node->{units};
        if ($u =~ /^seconds$/i) { $item->{units} = 's'; }
        elsif ($u =~ /^hundreds of seconds$/i) {
            $item->{units} = 's';
            push @pre, { type => 'MULTIPLIER', parameters => ['100'] };
        }
        elsif ($u =~ /^(milliseconds|milli-seconds)$/i) {
            $item->{units} = 's';
            push @pre, { type => 'MULTIPLIER', parameters => ['0.001'] };
        }
        elsif ($u =~ /^microseconds$/i) {
            $item->{units} = 's';
            push @pre, { type => 'MULTIPLIER', parameters => ['0.000001'] };
        }
        elsif ($u =~ /^(octets|bytes)$/i) { $item->{units} = 'B'; }
        elsif ($u =~ /^(k-octets|kbytes|kb)$/i) {
            $item->{units} = 'B';
            push @pre, { type => 'MULTIPLIER', parameters => ['1000'] };
        }
        elsif ($u =~ /^(bits per second)$/i) { $item->{units} = 'bps'; }
        elsif ($u =~ /^(kbps|kilobits per second)$/i) {
            $item->{units} = 'bps';
            push @pre, { type => 'MULTIPLIER', parameters => ['1000'] };
        }
        elsif ($u =~ /^percent$/i) { $item->{units} = '%'; }
        elsif ($u =~ /\/s$/i) { $item->{units} = substr($u, 0, -2) . '/sec'; }
        else { $item->{units} = $u; }
    }

    if (defined($node->{type}) && $node->{type} eq 'TICKS') {
        $item->{units} = 'uptime';
        push @pre, { type => 'MULTIPLIER', parameters => ['0.01'] };
    }

    if (is_counter_type($node)) {
        push @pre, { type => 'CHANGE_PER_SECOND', parameters => [] };
        if (!defined $item->{units} || $item->{units} eq '') { $item->{units} = '/sec'; }
        elsif ($item->{units} eq 's') { $item->{units} = '/sec'; }
        elsif ($item->{units} eq 'b') { $item->{units} = 'bps'; }
        elsif ($item->{units} !~ /\/sec$|ps$/) { $item->{units} .= '/sec'; }
    }

    return @pre;
}

sub add_valuemap_if_needed {
    my ($template, $node, $item) = @_;
    return unless $node->{enums} && ref($node->{enums}) eq 'HASH' && scalar keys %{ $node->{enums} };

    my $name = "$node->{moduleID}::$node->{label}";
    $name = substr($name, 0, 61) . '...' if length($name) > 64;

    my @mappings;
    foreach my $newvalue (sort { $node->{enums}{$a} <=> $node->{enums}{$b} } keys %{ $node->{enums} }) {
        push @mappings, { value => "$node->{enums}{$newvalue}", newvalue => "$newvalue" };
    }

    $template->{_valuemap_seen}{$name} = 1;
    $template->{_valuemap_data}{$name} = { name => $name, mappings => \@mappings };
    $item->{valuemap} = { name => $name };
}

sub node_is_valid_trap {
    my ($node) = @_;
    return defined($node->{type}) && ($node->{type} eq 'NOTIF' || $node->{type} eq 'TRAP');
}

sub node_is_current {
    my ($node) = @_;
    return 1 if node_is_valid_trap($node);
    return defined($node->{status}) && $node->{status} ne 'Obsolete';
}

sub node_is_valid_scalar {
    my ($node) = @_;
    return 0 unless node_is_current($node);
    return 0 unless defined $node->{type};
    return 1 if node_is_valid_trap($node);
    my $access = $node->{access} || '';
    return access_is($node, 'ReadOnly', 'read-only', 'ReadWrite', 'read-write', 'ReadCreate', 'read-create');
}

sub node_is_valid_table {
    my ($node) = @_;
    return 0 unless node_is_current($node);
    return 0 unless access_is($node, 'NoAccess', 'not-accessible');
    return 0 unless $node->{children} && ref($node->{children}) eq 'ARRAY';
    return 0 unless scalar @{ $node->{children} } == 1;

    my $row = $node->{children}[0];
    return 0 unless access_is($row, 'NoAccess', 'not-accessible');
    return 0 unless $row->{indexes} && ref($row->{indexes}) eq 'ARRAY' && scalar @{ $row->{indexes} };
    return 1;
}

sub item_tags {
    my ($component) = @_;
    return [ { tag => 'component', value => clean_str($component) } ];
}

sub base_snmp_item {
    my ($node, $key, $name) = @_;
    my $item = {
        uuid       => uuid_for('item', $key),
        name       => clean_str($name || $node->{label}),
        type       => 'SNMP_AGENT',
        snmp_oid   => $node->{objectID},
        key        => $key,
        delay      => $opts{delay},
        history    => $opts{history},
        status     => $opts{enableitems} ? 'ENABLED' : 'DISABLED',
        value_type => value_type_for_node($node),
        tags       => item_tags($node->{moduleID} || 'SNMP'),
    };

    $item->{trends} = $opts{trends} if $item->{value_type} eq 'FLOAT' || $item->{value_type} eq 'UNSIGNED';
    my @pre = normalize_units_and_preproc($node, $item);
    $item->{preprocessing} = \@pre if @pre;
    my $desc = clean_str($node->{description});
    $item->{description} = $desc if $desc ne '';
    return $item;
}

sub make_scalar_item {
    my ($template, $node) = @_;
    my $key = zbx_key_safe(($node->{moduleID} || 'MIB') . '.' . ($node->{label} || $node->{objectID}));
    my $item = base_snmp_item($node, $key, $node->{label});
    $item->{snmp_oid} = $node->{objectID} . '.0';
    add_valuemap_if_needed($template, $node, $item);
    push @{ $template->{items} }, $item;
}

sub make_trap_item {
    my ($template, $node) = @_;
    my $oid = $node->{objectID} || '';
    my $escaped = $oid;
    $escaped =~ s/\./\\./g;
    my $key = 'snmptrap["\\s' . $escaped . '\\s"]';
    my $item = {
        uuid       => uuid_for('trap', $key),
        name       => clean_str('SNMP Trap: ' . ($node->{moduleID} || '') . '::' . ($node->{label} || $oid)),
        type       => 'SNMP_TRAP',
        key        => $key,
        history    => $opts{history},
        trends     => '0',
        status     => $opts{enableitems} ? 'ENABLED' : 'DISABLED',
        value_type => 'LOG',
        logtimefmt => 'hh:mm:ss dd/MM/yyyy',
        tags       => item_tags($node->{moduleID} || 'SNMP trap'),
    };
    my $desc = clean_str($node->{description});
    $item->{description} = $desc if $desc ne '';
    push @{ $template->{items} }, $item;
}

sub make_table {
    my ($template, $table) = @_;
    my $row = $table->{children}[0];
    my @columns = grep { node_is_valid_scalar($_) && !node_is_valid_trap($_) } @{ $row->{children} || [] };

    if (!@columns) {
        warn "No readable scalar columns in table $table->{moduleID}::$table->{label} ($table->{objectID})\n";
        return;
    }

    my $table_name = clean_str(($table->{moduleID} || 'MIB') . '::' . ($table->{label} || $table->{objectID}));
    my $base_key = zbx_key_safe(($table->{moduleID} || 'MIB') . '.' . ($table->{label} || 'table'));
    my $walk_key = $base_key . '.walk';

    my $master = {
        uuid       => uuid_for('master_walk', $walk_key),
        name       => clean_str(($table->{label} || 'Table') . ' SNMP walk'),
        type       => 'SNMP_AGENT',
        snmp_oid   => 'walk[' . $row->{objectID} . ']',
        key        => $walk_key,
        delay      => $opts{delay},
        history    => $opts{history},
        trends     => '0',
        status     => $opts{enableitems} ? 'ENABLED' : 'DISABLED',
        value_type => 'TEXT',
        description => "Master SNMP walk item for $table_name. Used by dependent discovery and item prototypes.",
        tags       => item_tags($table->{label} || 'table'),
    };
    push @{ $template->{items} }, $master;

    my @lld_params;
    foreach my $col (@columns) {
        my $macro = '{#' . uc(zbx_key_safe($col->{label})) . '}';
        $macro =~ s/[.\-:]/_/g;
        push @lld_params, $macro, $col->{objectID}, snmp_walk_format_for_node($col);
    }

    my $discovery = {
        uuid        => uuid_for('discovery', $base_key . '.discovery'),
        name        => clean_str(($row->{label} || $table->{label}) . ' discovery'),
        type        => 'DEPENDENT',
        key         => $base_key . '.discovery',
        delay       => '0',
        lifetime    => '30d',
        status      => $opts{enableitems} ? 'ENABLED' : 'DISABLED',
        master_item => { key => $walk_key },
        preprocessing => [
            {
                type       => 'SNMP_WALK_TO_JSON',
                parameters => \@lld_params,
            }
        ],
        item_prototypes => [],
    };

    foreach my $col (@columns) {
        my $key_label = zbx_key_safe($col->{label});
        my $proto_key = $base_key . '.' . $key_label . '[{#SNMPINDEX}]';
        my $proto = {
            uuid        => uuid_for('prototype', $proto_key),
            name        => clean_str(($col->{label} || 'column') . ' [{#SNMPINDEX}]'),
            type        => 'DEPENDENT',
            key         => $proto_key,
            delay       => '0',
            history     => $opts{history},
            status      => $opts{enableitems} ? 'ENABLED' : 'DISABLED',
            value_type  => value_type_for_node($col),
            master_item => { key => $walk_key },
            preprocessing => [
                {
                    type       => 'SNMP_WALK_VALUE',
                    parameters => [ $col->{objectID} . '.{#SNMPINDEX}', snmp_walk_format_for_node($col) ],
                }
            ],
            tags => item_tags($table->{label} || 'table'),
        };
        $proto->{trends} = $opts{trends} if $proto->{value_type} eq 'FLOAT' || $proto->{value_type} eq 'UNSIGNED';
        my @extra_pre = normalize_units_and_preproc($col, $proto);
        push @{ $proto->{preprocessing} }, @extra_pre if @extra_pre;
        my $desc = clean_str($col->{description});
        $proto->{description} = $desc if $desc ne '';
        add_valuemap_if_needed($template, $col, $proto);
        push @{ $discovery->{item_prototypes} }, $proto;
    }

    push @{ $template->{discovery_rules} }, $discovery;
}

sub walk_tree {
    my ($template, $node) = @_;

    if (node_is_valid_trap($node)) {
        make_trap_item($template, $node);
    }
    elsif (node_is_valid_table($node)) {
        make_table($template, $node);
        return; # children are table rows/columns; they are handled as prototypes above
    }
    elsif (node_is_valid_scalar($node)) {
        make_scalar_item($template, $node);
    }

    foreach my $child (@{ $node->{children} || [] }) {
        walk_tree($template, $child);
    }
}

sub find_mib_node {
    my ($oid) = @_;
    return undef unless defined $oid && $oid ne '';
    return $SNMP::MIB{$oid} if exists $SNMP::MIB{$oid};

    if ($oid =~ /^\.?(\d+(?:\.\d+)*)$/) {
        my $bare = $1;
        return $SNMP::MIB{$bare}  if exists $SNMP::MIB{$bare};
        return $SNMP::MIB{".$bare"} if exists $SNMP::MIB{".$bare"};
    }

    # Net-SNMP often resolves MODULE::symbol through translateObj even when
    # the tied %SNMP::MIB hash does not have that exact string as a key.
    for my $candidate ($oid, ($oid =~ /^\./ ? substr($oid, 1) : ".$oid")) {
        my $translated;
        eval { $translated = SNMP::translateObj($candidate); 1 };
        if (defined $translated && $translated ne '') {
            return $SNMP::MIB{$translated} if exists $SNMP::MIB{$translated};
            return $SNMP::MIB{".$translated"} if exists $SNMP::MIB{".$translated"};
        }
        my $numeric;
        eval { $numeric = SNMP::translateObj($candidate, 0x01); 1 }; # best effort numeric
        if (defined $numeric && $numeric ne '') {
            return $SNMP::MIB{$numeric} if exists $SNMP::MIB{$numeric};
            return $SNMP::MIB{".$numeric"} if exists $SNMP::MIB{".$numeric"};
        }
    }

    foreach my $k (keys %SNMP::MIB) {
        my $n = $SNMP::MIB{$k};
        next unless $n;
        return $n if defined($n->{label}) && $n->{label} eq $oid;
        return $n if $oid =~ /::([^:]+)$/ && defined($n->{label}) && $n->{label} eq $1;
        return $n if defined($n->{objectID}) && ($n->{objectID} eq $oid || $n->{objectID} eq ".$oid");
    }
    return undef;
}

my ($mib_tmpdir, $mib_module, $mib_tmpfile) = prepare_mib_file($opts{mib_file});
warn "Loaded sanitized temporary MIB copy for $mib_module from $mib_tmpfile\n" if $opts{mib_file};

$SNMP::save_descriptions = 1;
SNMP::initMib();

my $root = find_mib_node($opts{oid});
if (!$root) {
    die "OID '$opts{oid}' not found in MIB tree. Check MIBS/MIBDIRS and try snmptranslate -On '$opts{oid}'.\n";
}

my $root_oid = $root->{objectID} || $opts{oid};
my $suffix = $opts{snmpver} > 2 ? " v$opts{snmpver}" : '';
my $template_name = $opts{name} || 'Template SNMP ' . ($root->{moduleID} || 'MIB') . ' - ' . ($root->{label} || $root_oid) . $suffix;

my $template = {
    uuid            => uuid_for('template', $template_name),
    template        => $template_name,
    name            => $template_name,
    description     => "Generated by mib2zabbix_zbx7_fixed.pl. Scalar OIDs are SNMP_AGENT items. Tables use SNMP walk[] master items, dependent LLD rules and dependent item prototypes.",
    groups          => [ { name => $opts{group} } ],
    items           => [],
    discovery_rules => [],
    macros          => [
        { macro => '{$MIB2ZABBIX_CMD}', value => $cmd },
        { macro => '{$OID}',            value => $root_oid },
        { macro => '{$OID_PATH}',       value => oid_path($root) },
        { macro => '{$OID_MOD}',        value => ($root->{moduleID} || '') },
        { macro => '{$SNMP_PORT}',      value => "$opts{snmpport}" },
    ],
    _valuemap_seen  => {},
    _valuemap_data  => {},
};

if ($opts{snmpver} < 3) {
    push @{ $template->{macros} }, { macro => '{$SNMP_COMMUNITY}', value => $opts{snmpcomm} };
}
else {
    push @{ $template->{macros} }, { macro => '{$SNMP_USER}',     value => $opts{v3user} };
    push @{ $template->{macros} }, { macro => '{$SNMP_CONTEXT}',  value => $opts{v3context} };
    push @{ $template->{macros} }, { macro => '{$SNMP_AUTHPASS}', value => $opts{v3auth_pass} };
    push @{ $template->{macros} }, { macro => '{$SNMP_PRIVPASS}', value => $opts{v3sec_pass} };
}

walk_tree($template, $root);

my @valuemaps = map { $template->{_valuemap_data}{$_} } sort keys %{ $template->{_valuemap_seen} };
delete $template->{_valuemap_seen};
delete $template->{_valuemap_data};
$template->{valuemaps} = \@valuemaps if @valuemaps;
delete $template->{items} unless @{ $template->{items} };
delete $template->{discovery_rules} unless @{ $template->{discovery_rules} };

my $export = {
    zabbix_export => {
        version => '7.0',
        template_groups => [
            { uuid => uuid_for('template_group', $opts{group}), name => $opts{group} }
        ],
        templates => [ $template ],
    }
};

my $json = JSON::PP->new->canonical(0)->pretty(1)->encode($export);

if ($opts{filename}) {
    open my $fh, '>:encoding(UTF-8)', $opts{filename} or die "Cannot write $opts{filename}: $!\n";
    print {$fh} $json;
    close $fh;
}
else {
    print $json;
}

