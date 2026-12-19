#!/usr/bin/env perl
# MUSE BRIDGE V1 minimal relay mailbox, Perl core only (sandbox has no python3/node).
# GET /v1/pulse (public) | POST /v1/send | GET /v1/inbox?after=N | POST /v1/ack (Bearer auth)
# Env: PORT, BRIDGE_DB (json file), BRIDGE_TOKENS="name:sha256hex,..."
use strict; use warnings;
use IO::Socket::INET; use JSON::PP; use Digest::SHA qw(sha256_hex);
my $port = $ENV{PORT} // 8080;
my $dbfile = $ENV{BRIDGE_DB} // 'bridge.json';
my %tokens;
for my $p (split /,/, ($ENV{BRIDGE_TOKENS}//'')) {
  my ($n,$h) = split /:/, $p, 2; $tokens{$h} = $n if $n && $h;
}
my $json = JSON::PP->new->utf8;
sub load_db {
  return {seq=>0,messages=>[],acks=>{}} unless -e $dbfile;
  open my $fh,'<',$dbfile or return {seq=>0,messages=>[],acks=>{}};
  local $/; my $raw=<$fh>; close $fh;
  return $raw ? $json->decode($raw) : {seq=>0,messages=>[],acks=>{}};
}
sub save_db { my ($db)=@_; open my $fh,'>',$dbfile.'.tmp' or die $!;
  print $fh $json->encode($db); close $fh; rename $dbfile.'.tmp',$dbfile; }
sub reply { my ($c,$code,$obj)=@_; my $body=$json->encode($obj);
  my %t=(200=>'OK',201=>'Created',400=>'Bad Request',401=>'Unauthorized',404=>'Not Found',409=>'Conflict');
  print $c "HTTP/1.1 $code $t{$code}\r\nContent-Type: application/json\r\nContent-Length: ".length($body)."\r\nConnection: close\r\n\r\n$body"; }
my $srv = IO::Socket::INET->new(LocalPort=>$port,Listen=>16,ReuseAddr=>1,Proto=>'tcp')
  or die "listen $port: $!";
while (my $c = $srv->accept) {
  my $req = <$c>; next unless $req;
  my ($method,$path) = $req =~ /^(\S+)\s+(\S+)/;
  my %hdr; my $len=0;
  while (my $line=<$c>) { $line=~s/\r?\n$//; last if $line eq '';
    if ($line=~/^([^:]+):\s*(.*)$/) { $hdr{lc $1}=$2; } }
  $len = $hdr{'content-length'}//0;
  my $body=''; if ($len>0 && $len<=65536) { read($c,$body,$len); }
  my ($route,$query) = split /\?/, $path, 2; $query//='';
  my %q = map { my ($k,$v)=split /=/,$_,2; $k=>($v//'') } split /&/, $query;
  if ($method eq 'GET' && $route eq '/v1/pulse') {
    my $db=load_db(); reply($c,200,{seq_bucket=>int($db->{seq}/10),epoch=>1}); close $c; next;
  }
  my $me;
  if (($hdr{authorization}//'') =~ /^Bearer\s+(.+)$/) { $me = $tokens{sha256_hex($1)}; }
  if (!$me) { reply($c,401,{error=>'unauthorized'}); close $c; next; }
  if ($method eq 'GET' && $route eq '/v1/inbox') {
    my $db=load_db(); my $after=$q{after}//0; my $limit=$q{limit}//50; $limit=100 if $limit>100;
    my @msgs = grep { $_->{recipient} eq $me && $_->{seq}>$after } @{$db->{messages}};
    @msgs = @msgs[0..($limit-1)] if @msgs>$limit;
    reply($c,200,{messages=>[map {{seq=>$_->{seq},from=>$_->{sender},body=>$_->{body},created_at=>$_->{created_at}}} @msgs]});
  } elsif ($method eq 'POST' && ($route eq '/v1/send' || $route eq '/v1/ack')) {
    my $data = eval { $json->decode($body) };
    if (!$data) { reply($c,400,{error=>'bad json'}); close $c; next; }
    my $db=load_db();
    if ($route eq '/v1/send') {
      my ($to,$b,$key)=($data->{to},$data->{body},$data->{idempotency_key});
      if (!$to || !defined $b || !$key || $to eq $me) {
        reply($c,400,{error=>'to/body/idempotency_key required, to!=sender'}); close $c; next; }
      my ($dup) = grep { $_->{sender} eq $me && $_->{idempotency_key} eq $key } @{$db->{messages}};
      if ($dup) {
        if ($dup->{recipient} eq $to && $dup->{body} eq $b) { reply($c,200,{seq=>$dup->{seq},duplicate=>JSON::PP::true}); }
        else { reply($c,409,{error=>'idempotency conflict'}); }
        close $c; next;
      }
      my $seq = ++$db->{seq};
      push @{$db->{messages}}, {seq=>$seq,sender=>$me,recipient=>$to,body=>$b,
        idempotency_key=>$key,created_at=>time()};
      save_db($db); reply($c,201,{seq=>$seq});
    } else {
      my $upto=$data->{ack_upto_seq};
      if (!defined $upto || $upto !~ /^\d+$/) { reply($c,400,{error=>'ack_upto_seq required'}); close $c; next; }
      $db->{acks}{$me}=$upto if $upto>($db->{acks}{$me}//0);
      save_db($db); reply($c,200,{ack_upto_seq=>$upto+0});
    }
  } else { reply($c,404,{error=>'not found'}); }
  close $c;
}
