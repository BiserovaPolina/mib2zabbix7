#!/usr/bin/env perl

=pod

=head1 NAME

mib2zabbix_zbx7.pl - SNMP MIB to Zabbix 7.x Template

=head1 SYNOPSIS

mib2zabbix_zbx7.pl -o <OID> [OPTIONS]...

Generates a Zabbix template XML from loaded Net-SNMP MIBs.
For SNMP tables it uses the modern Zabbix 7.x pattern:

    SNMP walk[] master item -> dependent LLD rule -> dependent item prototypes

=cut

use strict;
#use warnings;

use Cwd 'abs_path';
use Date::Format;
use Encode qw(decode encode);
use File::Basename;
use Pod::Usage;
use Getopt::Long;
use SNMP;
use XML::Simple;

use constant SCRIPT_NAME => basename($0);
use constant BASE_PATH   => dirname(abs_path($0));

# Zabbix Item status
use constant ZBX_ITEM_ENABLED       => 0;
use constant ZBX_ITEM_DISABLED      => 1;

# Zabbix Item Type IDs
use constant ZBX_ITEM_TYPE_SNMPV1      => 1;
use constant ZBX_ITEM_TYPE_SNMPV2      => 4;
use constant ZBX_ITEM_TYPE_SNMPV3      => 6;
use constant ZBX_ITEM_TYPE_SNMPTRAP    => 17;
use constant ZBX_ITEM_TYPE_DEPENDENT   => 18;

# Zabbix Item Value Type IDs
use constant ZBX_VAL_TYPE_FLOAT     => 0;
use constant ZBX_VAL_TYPE_CHAR      => 1;
use constant ZBX_VAL_TYPE_LOG       => 2;
use constant ZBX_VAL_TYPE_UINT      => 3;
use constant ZBX_VAL_TYPE_TEXT      => 4;

# Zabbix Item Storage types (delta)
use constant ZBX_ITEM_STORE_ASIS        => 0;
use constant ZBX_ITEM_STORE_SPEED       => 1;
use constant ZBX_ITEM_STORE_CHANGE      => 2;

# Zabbix Item SNMPv3 constants
use constant ZBX_V3_PRIV_DES            => 0;
use constant ZBX_V3_PRIV_AES            => 1;
use constant ZBX_V3_AUTH_MD5            => 0;
use constant ZBX_V3_AUTH_SHA            => 1;
use constant ZBX_V3_SEC_NOAUTHNOPRIV    => 0;
use constant ZBX_V3_SEC_AUTHNOPRIV      => 1;
use constant ZBX_V3_SEC_AUTHPRIV        => 2;

# Zabbix preprocessing type IDs
use constant ZBX_PREPROC_SNMP_WALK_VALUE   => 28;
use constant ZBX_PREPROC_SNMP_WALK_TO_JSON => 29;

my $type_map = {
    'BITS'          => ZBX_VAL_TYPE_TEXT,
    'COUNTER'       => ZBX_VAL_TYPE_UINT,
    'COUNTER32'     => ZBX_VAL_TYPE_UINT,
    'COUNTER64'     => ZBX_VAL_TYPE_UINT,
    'GAUGE'         => ZBX_VAL_TYPE_UINT,
    'GAUGE32'       => ZBX_VAL_TYPE_UINT,
    'INTEGER'       => ZBX_VAL_TYPE_FLOAT,
    'INTEGER32'     => ZBX_VAL_TYPE_FLOAT,
    'IPADDR'        => ZBX_VAL_TYPE_TEXT,
    'NETADDDR'      => ZBX_VAL_TYPE_TEXT,
    'NOTIF'         => ZBX_ITEM_TYPE_SNMPTRAP,
    'TRAP'          => ZBX_ITEM_TYPE_SNMPTRAP,
    'OBJECTID'      => ZBX_VAL_TYPE_TEXT,
    'OCTETSTR'      => ZBX_VAL_TYPE_TEXT,
    'OPAQUE'        => ZBX_VAL_TYPE_TEXT,
    'TICKS'         => ZBX_VAL_TYPE_UINT,
    'UNSIGNED32'    => ZBX_VAL_TYPE_UINT
};

my $snmpver_map = {
    1 => ZBX_ITEM_TYPE_SNMPV1,
    2 => ZBX_ITEM_TYPE_SNMPV2,
    3 => ZBX_ITEM_TYPE_SNMPV3
};

my $snmpv3_auth_level_map = {
    'noauthnopriv'  => ZBX_V3_SEC_NOAUTHNOPRIV,
    'authnopriv'    => ZBX_V3_SEC_AUTHNOPRIV,
    'authpriv'      => ZBX_V3_SEC_AUTHPRIV
};

my $snmpv3_auth_protocol_map = {
    'md5' => ZBX_V3_AUTH_MD5,
    'sha' => ZBX_V3_AUTH_SHA
};

my $snmpv3_sec_protocol_map = {
    'des' => ZBX_V3_PRIV_DES,
    'aes' => ZBX_V3_PRIV_AES
};

my $opts =  {
    delay               => 60,
    disc_delay          => 3600,
    enableitems         => 0,
    group               => 'Templates',
    history             => 7,
    trends              => 365,
    oid                 => '.1',
    snmpcomm            => 'public',
    snmpport            => 161,
    snmpver             => 2,
    v3auth_level        => 'noAuthNoPriv',
    v3context           => '',
    v3user              => '',
    v3auth_protocol     => 'md5',
    v3auth_pass         => '',
    v3sec_protocol      => 'des',
    v3sec_pass          => ''
};

my $cmd = basename($0) . " @ARGV";

Getopt::Long::Configure ("posix_default", "bundling");
GetOptions(
    'f|filename=s'       => \$opts->{ filename },
    'N|name=s'           => \$opts->{ name },
    'G|group=s'          => \$opts->{ group },
    'o|oid=s'            => \$opts->{ oid },
    'e|enable-items'     => \$opts->{ enableitems },
    'v|snmpver=i'        => \$opts->{ snmpver },
    'p|port=i'           => \$opts->{ snmpport },
    'c|community=s'      => \$opts->{ snmpcomm },
    'L|level=s'          => \$opts->{ v3auth_level },
    'n|context=s'        => \$opts->{ v3context },
    'u|username=s'       => \$opts->{ v3user },
    'a|auth=s'           => \$opts->{ v3auth_protocol },
    'A|authpass=s'       => \$opts->{ v3auth_pass },
    'x|privacy=s'        => \$opts->{ v3sec_protocol },
    'X|privpass=s'       => \$opts->{ v3sec_pass },
    'check-delay=i'      => \$opts->{ delay },
    'disc-delay=i'       => \$opts->{ disc_delay },
    'history=i'          => \$opts->{ history },
    'trends=i'           => \$opts->{ trends },
    'h|help'             => \$opts->{ help }
) || pod2usage();

pod2usage({ -exitval => 0 }) if ($opts->{ help });

die "Unsupported SNMP version '$opts->{ snmpver }'\n" unless defined $snmpver_map->{ $opts->{ snmpver } };

if ($opts->{ snmpver } == 3) {
    $opts->{ snmpcomm } = '';
    foreach my $pair (
        ['v3auth_level',    $snmpv3_auth_level_map,    'authentication level'],
        ['v3auth_protocol', $snmpv3_auth_protocol_map, 'authentication protocol'],
        ['v3sec_protocol',  $snmpv3_sec_protocol_map,  'privacy protocol']
    ) {
        my ($key, $map, $name) = @$pair;
        my $val = lc($opts->{$key});
        die "Unknown $name '$opts->{$key}'\n" unless defined $map->{$val};
        $opts->{$key} = $map->{$val};
    }
}

my %item_base_template = (
    allowed_hosts           => '',
    applications            => [],
    authtype                => '0',
    delay_flex              => '',
    ipmi_sensor             => '',
    params                  => '',
    password                => '',
    port                    => '{$SNMP_PORT}',
    privatekey              => '',
    publickey               => '',
    snmp_community          => $opts->{ snmpver } < 3 ? '{$SNMP_COMMUNITY}' : '',
    snmpv3_authpassphrase   => $opts->{ snmpver } == 3 ? '{$SNMP_AUTHPASS}' : '',
    snmpv3_authprotocol     => $opts->{ snmpver } == 3 ? $opts->{ v3auth_protocol } : '0',
    snmpv3_contextname      => $opts->{ snmpver } == 3 ? '{$SNMP_CONTEXT}' : '',
    snmpv3_privpassphrase   => $opts->{ snmpver } == 3 ? '{$SNMP_PRIVPASS}' : '',
    snmpv3_privprotocol     => $opts->{ snmpver } == 3 ? $opts->{ v3sec_protocol } : '0',
    snmpv3_securitylevel    => $opts->{ snmpver } == 3 ? $opts->{ v3auth_level } : '0',
    snmpv3_securityname     => $opts->{ snmpver } == 3 ? '{$SNMP_USER}' : '',
    status                  => ($opts->{ enableitems } ? ZBX_ITEM_ENABLED : ZBX_ITEM_DISABLED),
    username                => '',
);

my %item_template = (
    data_type               => '0',
    delay                   => $opts->{ delay },
    delta                   => '0',
    formula                 => '1',
    history                 => $opts->{ history },
    inventory_link          => '0',
    multiplier              => '0',
    trends                  => $opts->{ trends },
    units                   => '',
    valuemap                => '',
    logtimefmt              => '',
);
%item_template = (%item_base_template, %item_template);

my %disc_rule_template = (
    delay                   => $opts->{ disc_delay },
    lifetime                => '30d',
    filter                  => {
        evaltype            => 0,
        formula             => undef,
        conditions          => undef
    },
    host_prototypes         => [],
    item_prototypes         => [],
    graph_prototypes        => [],
    trigger_prototypes      => []
);
%disc_rule_template = (%item_base_template, %disc_rule_template);

my %trap_template = (
    allowed_hosts           => '', applications => [], authtype => 0, data_type => 0,
    delay => '0', delay_flex => '', delta => 0, description => '', formula => 1,
    history => $opts->{ history }, inventory_link => 0, ipmi_sensor => '',
    logtimefmt => 'hh:mm:ss dd/MM/yyyy', multiplier => '0', params => '',
    password => '', port => '', privatekey => '', publickey => '', snmp_community => '',
    snmp_oid => '', snmpv3_authpassphrase => '', snmpv3_authprotocol => 0,
    snmpv3_contextname => '', snmpv3_privpassphrase => '', snmpv3_privprotocol => 0,
    snmpv3_securitylevel => 0, snmpv3_securityname => '',
    status => ($opts->{ enableitems } ? ZBX_ITEM_ENABLED : ZBX_ITEM_DISABLED),
    trends => $opts->{ trends }, type => ZBX_ITEM_TYPE_SNMPTRAP, units => '',
    username => '', value_type => ZBX_VAL_TYPE_LOG, valuemap => ''
);

my %item_proto_template = ( application_prototypes  => undef );
%item_proto_template = (%item_template, %item_proto_template);

my $valuemaps = {};

sub utf8_sanitize {
    my ($malformed_utf8) = @_;
    return '' unless defined $malformed_utf8;
    my $octets = decode('UTF-8', $malformed_utf8, Encode::FB_DEFAULT);
    return encode('UTF-8', $octets, Encode::FB_DEFAULT);
}

sub oid_path {
    my ($oid) = @_;
    my $path = $oid->{ label } || '';
    my $node = $oid;
    while ($node = $node->{ parent }) {
        $path = "$node->{ label }.$path" if defined $node->{ label };
    }
    return $path;
}

sub zbx_key_safe {
    my ($s) = @_;
    $s = '' unless defined $s;
    $s =~ s/[^A-Za-z0-9_.-]/_/g;
    return $s;
}

sub oid_format_for_node {
    my ($node) = @_;
    # Zabbix formats for SNMP walk value/to JSON: 0 unchanged, 1 UTF-8 from HEX,
    # 2 MAC from HEX, 3 Integer from BITS.
    return 3 if defined($node->{ type }) && $node->{ type } eq 'BITS';
    return 0;
}

sub node_to_item {
    my ($node, $template) = @_;
    $template = $template || \%item_template;

    my $item = { %{ $template } };
    $item->{ name } = $node->{ label };
    $item->{ snmp_oid } = $node->{ objectID };

    if ($node->{ units }) {
        if ($node->{ units } =~ /^seconds$/i) { $item->{ units } = 's'; }
        elsif ($node->{ units } =~ /^(hundreds of seconds)$/i) { $item->{ units } = 's'; $item->{ multiplier } = '1'; $item->{ formula } = '100'; }
        elsif ($node->{ units } =~ /^(milliseconds|milli-seconds)$/i) { $item->{ units } = 's'; $item->{ multiplier } = '1'; $item->{ formula } = '.001'; }
        elsif ($node->{ units } =~ /^microseconds$/i) { $item->{ units } = 's'; $item->{ multiplier } = '1'; $item->{ formula } = '.000001'; }
        elsif ($node->{ units } =~ /^(octets|bytes)$/i) { $item->{ units } = 'B'; }
        elsif ($node->{ units } =~ /^(k-octets|kbytes|kb)$/i) { $item->{ units } = 'B'; $item->{ multiplier } = '1'; $item->{ formula } = '.001'; }
        elsif ($node->{ units } =~ /^(bits per second)$/i) { $item->{ units } = 'b'; }
        elsif ($node->{ units } =~ /^(kbps|kilobits per second)$/i) { $item->{ units } = 'b'; $item->{ multiplier } = '1'; $item->{ formula } = '.001'; }
        elsif ($node->{ units } =~ /^percent$/i) { $item->{ units } = '%'; }
        elsif ($node->{ units } =~ /\/s$/i) { $item->{ units } = substr($node->{ units }, 0, -2) . "/sec"; }
        else { $item->{ units } = $node->{ units }; }
    }

    %{ $item } = (%{ $template }, %{ $item } );
    $item->{ type } = $snmpver_map->{ $opts->{ snmpver } };
    $item->{ key } = zbx_key_safe("$node->{ moduleID }.$node->{ label }");

    if ($node->{ type }) {
        $item->{ value_type } = $type_map->{ $node->{ type } };
        print STDERR "No type mapping found for type $node->{ type } in $node->{ objectID }\n" unless defined($item->{ value_type });
    }

    if ($node->{ type } && grep { $_ eq $node->{ type } } qw(COUNTER COUNTER32 COUNTER64)) {
        $item->{ delta } = ZBX_ITEM_STORE_SPEED;
        if ($item->{ units } =~ /^s$/) { $item->{ units } = '/sec'; }
        elsif ($item->{ units } =~ /^b$/i) { $item->{ units } .= 'ps'; }
        else { $item->{ units } .= '/sec'; }
    }

    if ($node->{ type } && $node->{ type } eq 'TICKS') {
        $item->{ multiplier } = '1';
        $item->{ formula } = '.01';
        $item->{ units } = 'uptime';
    }

    $item->{ description } = utf8_sanitize($node->{ description });
    if ($item->{ description }) {
        $item->{ description } =~ s/^\s+|\s+$|\n//g;
        $item->{ description } =~ s/\s{2,}/ /g;
    }

    if ($node->{ enums } && scalar keys %{ $node->{ enums } }) {
        my $map_name = "$node->{ moduleID }::$node->{ label }";
        $map_name = substr($map_name,0,61) . "..." if length($map_name) > 64;
        $valuemaps->{ $map_name }->{ 'mappings' } = [];
        foreach(keys %{ $node->{ enums } }) {
            push(@{ $valuemaps->{ $map_name }->{ 'mappings' } }, { value => $node->{ enums }->{ $_ }, newvalue => $_ });
        }
        $item->{ valuemap } = { name => $map_name };
    }

    return $item;
}

sub node_to_trapitem {
    my ($node, $template) = @_;
    $template = $template || \%trap_template;
    my $item = { %{ $template } };
    $item->{ name } = "SNMP Trap: $node->{ moduleID }::$node->{ label }";
    %{ $item } = (%{ $template }, %{ $item } );
    my $oid = $node->{ objectID };
    $oid =~ s/\./\\./g;
    $item->{ key } = "snmptrap[\"\\s$oid\\s\"]";

    my $desc = '';
    if ($node->{ description }) {
        $desc = $node->{ description };
        $desc =~ s/^\s+|\s+$|\n//g;
        $desc =~ s/\s{2,}/ /g;
    }

    if (defined($node->{ varbinds }) && scalar @{ $node->{ varbinds } }) {
        $desc .= "\n\n" if $desc ne '';
        $desc .= "Varbinds:\n";
        for(my $i = 0; $i < scalar @{ $node->{ varbinds } }; $i++) {
            my $varbind_label = $node->{ varbinds }[$i];
            $desc .= "$i. $varbind_label";
            my $varbind_path = "$node->{ moduleID }::$varbind_label";
            my $varbind = $SNMP::MIB{ $varbind_path };
            if (defined($varbind)) {
                $desc .= " ($varbind->{ type })\n" if $varbind->{ type };
                if ($varbind->{ description }) {
                    my $vbdesc = $varbind->{ description };
                    $vbdesc =~ s/[ \t]+/ /g;
                    $vbdesc =~ s/^ ?/      /mg;
                    $desc .= "$vbdesc\n\n";
                }
            } else { $desc .= "\n"; }
        }
    }
    $item->{ description } = $desc;
    return $item;
}

sub node_is_valid_trap {
    my ($node) = @_;
    return (defined($node->{ type }) && ($node->{ type } eq 'NOTIF' || $node->{ type } eq 'TRAP'));
}

sub node_is_current {
    my ($node) = @_;
    return (node_is_valid_trap($node) || (defined($node->{ status }) && $node->{ status } ne 'Obsolete'));
}

sub node_is_valid_scalar {
    my ($node) = @_;
    return (
        node_is_current($node)
        && $node->{ type }
        && (
            $node->{ type } eq 'NOTIF' || $node->{ type } eq 'TRAP'
            || (($node->{ access } || '') eq 'ReadOnly' || ($node->{ access } || '') eq 'ReadWrite')
        )
    );
}

sub node_is_valid_table {
    my ($node) = @_;
    return (
        node_is_current($node)
        && (($node->{ access } || '') eq 'NoAccess')
        && $node->{ children }
        && (scalar @{ $node->{ children } }) == 1
        && (($node->{ children }[0]->{ access } || '') eq 'NoAccess')
        && $node->{ children }[0]->{ indexes }
        && (scalar @{ $node->{ children }[0]->{ indexes } })
    );
}

sub build_modern_table_discovery {
    my ($template, $table, $appname) = @_;
    my $row = $table->{ children }[0];

    print STDERR "Warning: $table->{ moduleID }::$table->{ label } appears to be a table but does not have the 'Table' suffix\n"
        if ($table->{ label } !~ /Table/);
    print STDERR "Warning: $row->{ moduleID }::$row->{ label } appears to be a table entry but does not have the 'Entry' suffix\n"
        if ($row->{ label } !~ /Entry/);

    my @columns = grep { node_is_valid_scalar($_) } @{ $row->{ children } };
    if (!@columns) {
        print STDERR "No readable scalar columns found in table $table->{ moduleID }::$table->{ label } ($table->{ objectID })\n";
        return;
    }

    my $base = zbx_key_safe("$table->{ moduleID }.$table->{ label }");
    my $walk_key = "$base.walk";

    my $walk_item = {
        %{ \%item_template },
        name         => "$table->{ label } SNMP walk",
        key          => $walk_key,
        type         => $snmpver_map->{ $opts->{ snmpver } },
        value_type   => ZBX_VAL_TYPE_TEXT,
        snmp_oid     => "walk[$row->{ objectID }]",
        delay        => $opts->{ delay },
        history      => $opts->{ history },
        trends       => '0',
        description  => "Master SNMP walk item for $table->{ moduleID }::$table->{ label }. Dependent LLD and item prototypes use this value.",
        applications => [{ name => $appname }]
    };
    push(@{ $template->{ items } }, $walk_item);
    $template->{ apptags }->{ $appname } = 1;

    my @lld_params;
    foreach my $column (@columns) {
        my $macro = '{#' . uc($column->{ label }) . '}';
        push @lld_params, join("\n", $macro, $column->{ objectID }, oid_format_for_node($column));
    }

    my $disc_rule = {
        %{ \%disc_rule_template },
        name           => "$row->{ label } Discovery",
        key            => "$base.discovery",
        type           => ZBX_ITEM_TYPE_DEPENDENT,
        master_item    => { key => $walk_key },
        snmp_oid       => '',
        delay          => '0',
        lifetime       => '30d',
        preprocessing  => [{
            type                 => ZBX_PREPROC_SNMP_WALK_TO_JSON,
            params               => join("\n", @lld_params),
            error_handler        => 0,
            error_handler_params => ''
        }],
        item_prototypes    => [],
        graph_prototypes   => [],
        trigger_prototypes => [],
        host_prototypes    => []
    };

    delete($disc_rule->{ applications });
    delete($disc_rule->{ data_type });

    foreach my $column (@columns) {
        my $proto = node_to_item($column, \%item_proto_template);
        my $fmt = oid_format_for_node($column);
        my $key_label = zbx_key_safe($column->{ label });

        $proto->{ name }        = "$column->{ label } for {#SNMPINDEX}";
        $proto->{ key }         = "$key_label[{#SNMPINDEX}]";
        $proto->{ type }        = ZBX_ITEM_TYPE_DEPENDENT;
        $proto->{ snmp_oid }    = '';
        $proto->{ master_item } = { key => $walk_key };
        $proto->{ delay }       = '0';
        $proto->{ preprocessing } = [{
            type                 => ZBX_PREPROC_SNMP_WALK_VALUE,
            params               => "$column->{ objectID}.{#SNMPINDEX}\n$fmt",
            error_handler        => 0,
            error_handler_params => ''
        }];
        $proto->{ applications } = [{ name => $appname }];

        push(@{ $disc_rule->{ item_prototypes } }, $proto);
        $template->{ apptags }->{ $appname } = 1;
    }

    push(@{ $template->{ discovery_rules } }, $disc_rule);
}

sub build_template {
    my ($template, $node) = @_;

    if (node_is_current($node)) {
        my $parent_label = $node->{ parent } ? $node->{ parent }->{ label } : $node->{ label };
        my $appname = "$node->{ moduleID }::$parent_label";

        if (node_is_valid_trap($node)) {
            my $item = node_to_trapitem($node);
            $item->{ applications } = [{ name => $appname }];
            $template->{ apptags }->{ $appname } = 1;
            push(@{ $template->{ items } }, $item );

            foreach(@{ $node->{ children } || [] }) {
                my $child_item = node_to_trapitem($_);
                $child_item->{ applications } = [{ name => $appname }];
                $template->{ apptags }->{ $appname } = 1;
                push(@{ $template->{ items } }, $child_item );
            }

        } elsif (node_is_valid_scalar($node)) {
            my $item = node_to_item($node);
            $item->{ snmp_oid } = "$item->{ snmp_oid }.0";
            $item->{ applications } = [{ name => $appname }];
            $template->{ apptags }->{ $appname } = 1;
            push(@{ $template->{ items } }, $item );

        } elsif (node_is_valid_table($node)) {
            build_modern_table_discovery($template, $node, $appname);
        }
    }

    foreach my $child (@{ $node->{ children } || [] }) {
        build_template($template, $child);
    }
}

$SNMP::save_descriptions = 1;
SNMP::initMib();

if ($opts->{ oid } !~ m/^\./) { $opts->{ oid } = "." . $opts->{ oid }; }

my $oid_root = $SNMP::MIB{ $opts->{ oid } };
if (!$oid_root || $oid_root->{ objectID } ne $opts->{ oid }) {
    print STDERR "OID $opts->{ oid } not found in MIB tree. Check MIBDIRS/MIBS and root OID.\n";
    exit 1;
}

my $suffix = $opts->{ snmpver } > 2 ? " v$opts->{ snmpver }" : '';
my $template_name = $opts->{ name } || "Template SNMP $oid_root->{ moduleID } - $oid_root->{ label }$suffix";
my $template = {
    name            => $template_name,
    template        => $template_name,
    description     => "Generated by mib2zabbix_zbx7.pl. Tables use modern Zabbix 7.x SNMP walk[] + dependent LLD + dependent item prototypes.",
    apptags         => {},
    applications    => [],
    discovery_rules => [],
    groups          => [{ name => $opts->{ group } }],
    items           => [],
    macros          => [
        { macro => '{$MIB2ZABBIX_CMD}', value => $cmd },
        { macro => '{$OID}',            value => "$oid_root->{ objectID }" },
        { macro => '{$OID_PATH}',       value => oid_path($oid_root) },
        { macro => '{$OID_MOD}',        value => $oid_root->{ moduleID } },
        { macro => '{$SNMP_PORT}',      value => $opts->{ snmpport } }
    ]
};

if($opts->{ snmpver } < 3) {
    push(@{ $template->{ macros } }, { macro => '{$SNMP_COMMUNITY}', value => $opts->{ snmpcomm } });
} elsif($opts->{ snmpver } == 3) {
    push(@{ $template->{ macros } }, { macro => '{$SNMP_USER}',     value => $opts->{ v3user } });
    push(@{ $template->{ macros } }, { macro => '{$SNMP_CONTEXT}',  value => $opts->{ v3context } });
    push(@{ $template->{ macros } }, { macro => '{$SNMP_AUTHPASS}', value => $opts->{ v3auth_pass } });
    push(@{ $template->{ macros } }, { macro => '{$SNMP_PRIVPASS}', value => $opts->{ v3sec_pass } });
}

build_template($template, $oid_root);

@{ $template->{ applications } } = map { { name => $_ } } sort keys %{ $template->{ apptags } };
delete($template->{ apptags });

my $time = time();
my $output = {
    version     => '7.0',
    date        => time2str("%Y-%m-%dT%H:%M:%SZ", $time),
    groups      => $template->{ groups },
    templates   => [$template],
    triggers    => [],
    graphs      => [],
    value_maps  => [%{ $valuemaps } ? $valuemaps : ()]
};

my $fh = *STDOUT;
if ($opts->{ filename }) {
    open($fh, ">$opts->{ filename }") or die "$!";
}

XMLout($output,
    OutputFile      => \$fh,
    XMLDecl         => "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
    RootName        => 'zabbix_export',
    NoAttr          => 1,
    SuppressEmpty   => undef,
    GroupTags       => {
        'applications'          => 'application',
        'groups'                => 'group',
        'templates'             => 'template',
        'items'                 => 'item',
        'macros'                => 'macro',
        'discovery_rules'       => 'discovery_rule',
        'item_prototypes'       => 'item_prototype',
        'trigger_prototypes'    => 'trigger_prototype',
        'graph_prototypes'      => 'graph_prototype',
        'host_prototypes'       => 'host_prototype',
        'value_maps'            => %{ $valuemaps } ? 'value_map' : undef,
        'mappings'              => 'mapping',
        'preprocessing'         => 'step'
    }
);

close $fh if ($opts->{ filename });
