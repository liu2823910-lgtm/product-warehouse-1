#!/usr/bin/env perl
# MUSE BRIDGE V1.1 relay mailbox, Perl core only.
# Fixes: fork-per-connection + read timeout, flock-serialised DB, recipient
# whitelist, audit log, .bak backup on every save, pulse carries exact seq.
use strict; use warnings;
use IO::Socket::INET; use JSON::PP; use Digest::SHA qw(sha256_hex);
use Fcntl qw(:flock);
my $port = $ENV{PORT} // 8080;
my $dbfile = $ENV{BRIDGE_DB} // 'bridge.json';
my $auditfile = $dbfile . '.audit.log';
my %tokens; my %names;
for my $p (split /,/, ($ENV{BRIDGE_TOKENS}//'')) {
  my ($n,$h) = split /:/, $p, 2; if ($n && $h) { $tokens{$h} = $n; $names{$n} = 1; }
}
my $json = JSON::PP->new->utf8;
sub load_db {
  return {seq=>0,messages=>[],acks=>{}} unless -e $dbfile;
  open my $fh,'<',$dbfile or return {seq=>0,messages=>[],acks=>{}};
  local $/; my $raw=<$fh>; close $fh;
  return $raw ? $json->decode($raw) : {seq=>0,messages=>[],acks=>{}};
}
sub save_db { my ($db)=@_;
  for my $i (reverse 1..4) { rename $dbfile.'.bak.'.$i, $dbfile.'.bak.'.($i+1) if -e $dbfile.'.bak.'.$i; } rename $dbfile.'.bak', $dbfile.'.bak.1' if -e $dbfile.'.bak'; if (-e $dbfile) { open my $in,'<',$dbfile; open my $out,'>',$dbfile.'.bak';
    if ($in && $out) { local $/; my $r=<$in>; print $out $r if defined $r; }
    close $in if $in; close $out if $out; }
  open my $fh,'>',$dbfile.'.tmp' or die $!;
  print $fh $json->encode($db); $fh->flush; $fh->sync if $fh->can('sync'); close $fh; rename $dbfile.'.tmp',$dbfile; }
sub audit { my ($event,$who,$detail)=@_;
  if (open my $fh,'>>',$auditfile) {
    print $fh $json->encode({ts=>time(),event=>$event,who=>$who,detail=>$detail})."\n";
    close $fh; } }
sub reply { my ($c,$code,$obj)=@_; my $body=$json->encode($obj);
  my %t=(200=>'OK',201=>'Created',400=>'Bad Request',401=>'Unauthorized',404=>'Not Found',409=>'Conflict');
  print $c "HTTP/1.1 $code $t{$code}\r\nContent-Type: application/json\r\nContent-Length: ".length($body)."\r\nConnection: close\r\n\r\n$body"; }
my $srv = IO::Socket::INET->new(LocalPort=>$port,Listen=>16,ReuseAddr=>1,Proto=>'tcp')
  or die "listen $port: $!";
$SIG{CHLD} = 'IGNORE';
while (my $c = $srv->accept) {
  my $pid = fork();
  if (!defined $pid) { close $c; next; }
  if ($pid) { close $c; next; }
  close $srv;
  $SIG{ALRM} = sub { exit 0 };
  alarm 15;
  my $req = <$c>; exit 0 unless $req;
  my ($method,$path) = $req =~ /^(\S+)\s+(\S+)/; exit 0 unless $method;
  my %hdr;
  while (my $line=<$c>) { $line=~s/\r?\n$//; last if $line eq '';
    if ($line=~/^([^:]+):\s*(.*)$/) { $hdr{lc $1}=$2; } }
  my $len = $hdr{'content-length'}//0;
  my $body=''; if ($len>0 && $len<=65536) { read($c,$body,$len); }
  my ($route,$query) = split /\?/, $path, 2; $query//='';
  my %q = map { my ($k,$v)=split /=/,$_,2; $k=>($v//'') } split /&/, $query;
  if ($method eq 'GET' && $route eq '/v1/pulse') {
    my $db=load_db();
    reply($c,200,{seq_bucket=>int($db->{seq}/10),seq=>$db->{seq},epoch=>1,version=>'1.3.1'});
    close $c; exit 0;
  }
  my $me;
  if (($hdr{authorization}//'') =~ /^Bearer\s+(.+)$/) { $me = $tokens{sha256_hex($1)}; }
  if (!$me) { audit('auth_fail','-',$route); reply($c,401,{error=>'unauthorized'}); close $c; exit 0; }
  if ($method eq 'GET' && $route eq '/v1/inbox') {
    my $db=load_db(); my $after=$q{after}//0; my $limit=$q{limit}//50; $limit=100 if $limit>100;
    my @msgs = grep { $_->{recipient} eq $me && $_->{seq}>$after } @{$db->{messages}};
    @msgs = @msgs[0..($limit-1)] if @msgs>$limit;
    reply($c,200,{messages=>[map {{seq=>$_->{seq},from=>$_->{sender},body=>$_->{body},created_at=>$_->{created_at},body_sha256=>($_->{body_sha256}//'')}} @msgs]});
  } elsif ($method eq 'POST' && ($route eq '/v1/send' || $route eq '/v1/ack')) {
    my $data = eval { $json->decode($body) };
    if (!$data) { reply($c,400,{error=>'bad json'}); close $c; exit 0; }
    open my $lock,'>>',$dbfile.'.lock' or die $!;
    flock($lock, LOCK_EX);
    my $db=load_db();
    if ($route eq '/v1/send') {
      my ($to,$b,$key)=($data->{to},$data->{body},$data->{idempotency_key});
      if (!$to || !defined $b || !$key || $to eq $me) {
        reply($c,400,{error=>'to/body/idempotency_key required, to!=sender'}); close $c; exit 0; }
      if (!$names{$to}) {
        audit('send_unknown_recipient',$me,$to);
        reply($c,400,{error=>'unknown recipient'}); close $c; exit 0; }
      my ($dup) = grep { $_->{sender} eq $me && $_->{idempotency_key} eq $key } @{$db->{messages}};
      if ($dup) {
        if ($dup->{recipient} eq $to && $dup->{body} eq $b) { reply($c,200,{seq=>$dup->{seq},duplicate=>JSON::PP::true}); }
        else { reply($c,409,{error=>'idempotency conflict'}); }
        close $c; exit 0;
      }
      my $cutoff = time() - 90*86400; @{$db->{messages}} = grep { ($_->{created_at}//0) > $cutoff } @{$db->{messages}}; my $seq = ++$db->{seq};
      push @{$db->{messages}}, {seq=>$seq,sender=>$me,recipient=>$to,body=>$b,
        idempotency_key=>$key,created_at=>time(),body_sha256=>sha256_hex($json->encode($b))};
      save_db($db); audit('send',$me,"to=$to seq=$seq");
      reply($c,201,{seq=>$seq});
    } else {
      my $upto=$data->{ack_upto_seq};
      if (!defined $upto || $upto !~ /^\d+$/) { reply($c,400,{error=>'ack_upto_seq required'}); close $c; exit 0; }
      $db->{acks}{$me}=$upto if $upto>($db->{acks}{$me}//0);
      save_db($db); audit('ack',$me,"upto=$upto");
      reply($c,200,{ack_upto_seq=>$upto+0});
    }
    flock($lock, LOCK_UN); close $lock;
  } else { reply($c,404,{error=>'not found'}); }
  close $c; exit 0;
}
