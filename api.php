<?php
// Backend for the Admin Panel. Needs PHP 7.2+ (standard on almost all shared hosting).
session_set_cookie_params(['httponly'=>true,'samesite'=>'Strict','secure'=>!empty($_SERVER['HTTPS'])]);
session_start();
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
$D=__DIR__.'/data/'; $AUTH=$D.'auth.php'; $SITE=$D.'site.json'; $UP=__DIR__.'/uploads/';
function out($a,$c=200){http_response_code($c);echo json_encode($a,JSON_UNESCAPED_UNICODE);exit;}
function body(){$j=json_decode(file_get_contents('php://input'),true);return is_array($j)?$j:[];}
function auth_read(){global $AUTH;$t=@file_get_contents($AUTH);if($t===false)return null;$p=strpos($t,"\n");return json_decode(substr($t,$p+1),true);}
function auth_write($a){global $AUTH;file_put_contents($AUTH,"<?php http_response_code(404);exit; ?>\n".json_encode($a),LOCK_EX);}
if(!is_dir($D))@mkdir($D,0755,true);
if(!is_dir($UP))@mkdir($UP,0755,true);
if(!file_exists($AUTH))auth_write(['user'=>'admin','hash'=>password_hash('Admin@123',PASSWORD_DEFAULT),'default'=>true]);
$act=$_GET['a']??'';
$logged=!empty($_SESSION['ok']);
if(empty($_SESSION['csrf']))$_SESSION['csrf']=bin2hex(random_bytes(16));
function need_login(){global $logged;if(!$logged)out(['ok'=>false,'error'=>'Please log in.'],401);
 $h=$_SERVER['HTTP_X_CSRF_TOKEN']??'';if(!hash_equals($_SESSION['csrf'],$h))out(['ok'=>false,'error'=>'Session expired. Please log in again.'],403);}
if($act==='me'){$a=auth_read();out(['ok'=>$logged,'csrf'=>$logged?$_SESSION['csrf']:'','default'=>$logged&&!empty($a['default'])]);}
if($act==='login'){
 $j=body();$a=auth_read();$ip=md5($_SERVER['REMOTE_ADDR']??'x');$f=$D.'attempts.php';
 $t=[];$raw=@file_get_contents($f);if($raw!==false){$t=json_decode(substr($raw,strpos($raw,"\n")+1),true);if(!is_array($t))$t=[];}
 $now=time();$t[$ip]=array_values(array_filter($t[$ip]??[],function($x)use($now){return $x>$now-600;}));
 if(count($t[$ip])>=8)out(['ok'=>false,'error'=>'Too many attempts. Please wait 10 minutes and try again.'],429);
 if($a&&hash_equals((string)$a['user'],(string)($j['user']??''))&&password_verify((string)($j['pass']??''),$a['hash'])){
  session_regenerate_id(true);$_SESSION['ok']=1;$_SESSION['csrf']=bin2hex(random_bytes(16));
  unset($t[$ip]);file_put_contents($f,"<?php exit; ?>\n".json_encode($t),LOCK_EX);
  out(['ok'=>true,'csrf'=>$_SESSION['csrf'],'default'=>!empty($a['default'])]);}
 $t[$ip][]=$now;file_put_contents($f,"<?php exit; ?>\n".json_encode($t),LOCK_EX);sleep(1);
 out(['ok'=>false,'error'=>'Wrong username or password.'],401);}
if($act==='logout'){$_SESSION=[];session_destroy();out(['ok'=>true]);}
if($act==='save'){
 need_login();$j=body();
 foreach(['text','meta','services','awards','projects','featured','testimonials','brands','stats','settings','images'] as $k)if(!isset($j[$k])||!is_array($j[$k]))out(['ok'=>false,'error'=>'Incomplete data, nothing was saved.'],400);
 $s=json_encode($j,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_PRETTY_PRINT);
 if($s===false||strlen($s)>3000000)out(['ok'=>false,'error'=>'Data too large.'],400);
 if(file_exists($SITE))@copy($SITE,$D.'site.bak.json');
 $tmp=$SITE.'.tmp';if(file_put_contents($tmp,$s,LOCK_EX)===false||!rename($tmp,$SITE))out(['ok'=>false,'error'=>'Could not write data/site.json. Check that the data folder is writable.'],500);
 out(['ok'=>true,'time'=>date('c')]);}
if($act==='upload'){
 need_login();$f=$_FILES['file']??null;
 if(!$f||$f['error']!==UPLOAD_ERR_OK)out(['ok'=>false,'error'=>'Upload failed. The file may be too large for your hosting.'],400);
 if($f['size']>8*1024*1024)out(['ok'=>false,'error'=>'Image is over 8 MB.'],400);
 $i=@getimagesize($f['tmp_name']);$ext=['image/jpeg'=>'jpg','image/png'=>'png','image/gif'=>'gif','image/webp'=>'webp'];
 if(!$i||!isset($ext[$i['mime']]))out(['ok'=>false,'error'=>'Please upload a JPG, PNG, WebP or GIF image.'],400);
 $n=bin2hex(random_bytes(8)).'.'.$ext[$i['mime']];
 if(!move_uploaded_file($f['tmp_name'],$UP.$n))out(['ok'=>false,'error'=>'Could not save the image. Check that the uploads folder is writable.'],500);
 out(['ok'=>true,'url'=>'uploads/'.$n]);}
if($act==='password'){
 need_login();$j=body();$a=auth_read();$u=trim((string)($j['user']??''));$n=(string)($j['new']??'');
 if(!password_verify((string)($j['current']??''),$a['hash']))out(['ok'=>false,'error'=>'Your current password is not correct.'],400);
 if(strlen($n)<8)out(['ok'=>false,'error'=>'The new password must be at least 8 characters.'],400);
 if($n==='Admin@123')out(['ok'=>false,'error'=>'Please choose a different password from the default.'],400);
 if($u===''||strlen($u)>40)out(['ok'=>false,'error'=>'Please enter a username.'],400);
 auth_write(['user'=>$u,'hash'=>password_hash($n,PASSWORD_DEFAULT),'default'=>false]);out(['ok'=>true]);}
if($act==='contact'){
 $j=body();if(!empty($j['website']))out(['ok'=>true]);
 $n=trim(strip_tags((string)($j['name']??'')));$e=trim((string)($j['email']??''));$m=trim((string)($j['message']??''));
 if($n===''||$m===''||!filter_var($e,FILTER_VALIDATE_EMAIL))out(['ok'=>false],400);
 $c=($_SESSION['cc']??0);if($c>=5)out(['ok'=>false],429);$_SESSION['cc']=$c+1;
 $s=json_decode(@file_get_contents($SITE),true);$to=$s['settings']['email']??'';if(!filter_var($to,FILTER_VALIDATE_EMAIL))out(['ok'=>false],500);
 $t=str_replace(["\r","\n"],' ',(string)($j['type']??'')).'';
 $b="Name: $n\nEmail: $e\nProject type: $t\nBudget: ".str_replace(["\r","\n"],' ',(string)($j['budget']??''))."\n\n$m";
 $h="From: website@".preg_replace('/^www\./','',$_SERVER['HTTP_HOST']??'localhost')."\r\nReply-To: ".str_replace(["\r","\n"],'',$e)."\r\nContent-Type: text/plain; charset=UTF-8";
 if(@mail($to,'Free backlink audit request: '.$t,$b,$h))out(['ok'=>true]);out(['ok'=>false],500);}
out(['ok'=>false,'error'=>'Unknown request.'],404);
