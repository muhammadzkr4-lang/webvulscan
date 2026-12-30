<?php
declare(strict_types=1);

/* Passive, low-impact checks only. DNS is resolved and public IPs are pinned for each request. */
function public_target(string $url): array {
    $parts=parse_url($url);
    if (!$parts || empty($parts['host'])) throw new RuntimeException('Invalid target URL.');
    $scheme=strtolower($parts['scheme'] ?? '');
    if (!in_array($scheme,['http','https'],true)) throw new RuntimeException('Only HTTP and HTTPS targets are supported.');
    if (!empty($parts['user']) || !empty($parts['pass'])) throw new RuntimeException('URLs containing embedded credentials are not accepted.');
    $host=strtolower(rtrim($parts['host'],'.'));
    if ($host==='localhost' || str_ends_with($host,'.localhost') || str_ends_with($host,'.local')) throw new RuntimeException('Local and private network targets are blocked.');
    $port=(int)($parts['port'] ?? ($scheme==='https'?443:80));
    if (($scheme==='https' && $port!==443) || ($scheme==='http' && $port!==80)) throw new RuntimeException('Only standard HTTP port 80 and HTTPS port 443 are allowed.');
    $records=@dns_get_record($host,DNS_A);
    $ips=[];
    if (is_array($records)) foreach($records as $rec) if (!empty($rec['ip'])) $ips[]=$rec['ip'];
    $single=@gethostbyname($host); if ($single && $single!==$host) $ips[]=$single;
    $ips=array_values(array_unique($ips));
    if (!$ips) throw new RuntimeException('Target hostname did not resolve.');
    foreach($ips as $ip) if (!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_NO_PRIV_RANGE|FILTER_FLAG_NO_RES_RANGE)) throw new RuntimeException('Target resolves to a private or reserved IP address. This scanner blocks internal network access.');
    return [$host,$ips[0],$scheme,$port];
}
function safe_fetch(string $url, array $config): array {
    [$host,$ip,$scheme,$port]=public_target($url);
    $ch=curl_init($url);
    $headers=[];
    curl_setopt_array($ch,[
        CURLOPT_RETURNTRANSFER=>true,CURLOPT_FOLLOWLOCATION=>false,CURLOPT_CONNECTTIMEOUT=>5,
        CURLOPT_TIMEOUT=>(int)($config['app']['scan_timeout']??8),CURLOPT_MAXREDIRS=>0,
        CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,
        CURLOPT_USERAGENT=>$config['app']['user_agent']??'WebVulScanPro/1.0',
        CURLOPT_HTTPHEADER=>['Accept: text/html,application/xhtml+xml;q=0.9,*/*;q=0.5'],
        CURLOPT_HEADERFUNCTION=>function($ch,$line)use(&$headers){$len=strlen($line);$p=explode(':',$line,2);if(count($p)===2)$headers[strtolower(trim($p[0]))]=trim($p[1]);return $len;},
        CURLOPT_RESOLVE=>[$host.':'.$port.':'.$ip],
        CURLOPT_PROTOCOLS=>CURLPROTO_HTTP|CURLPROTO_HTTPS
    ]);
    $body=curl_exec($ch);$err=curl_error($ch);$info=curl_getinfo($ch);curl_close($ch);
    if($body===false) return ['ok'=>false,'error'=>$err,'status'=>(int)($info['http_code']??0),'headers'=>$headers,'body'=>'','info'=>$info];
    return ['ok'=>true,'error'=>'','status'=>(int)($info['http_code']??0),'headers'=>$headers,'body'=>(string)$body,'info'=>$info];
}
function save_finding(PDO $pdo,int $scanId,string $title,string $severity,string $category,string $url,string $description,string $recommendation,string $evidence=''):void{
 $q=$pdo->prepare('INSERT INTO findings(scan_id,title,severity,category,affected_url,description,recommendation,evidence) VALUES(?,?,?,?,?,?,?,?)');
 $q->execute([$scanId,$title,$severity,$category,$url,$description,$recommendation,$evidence]);
}
function run_passive_scan(PDO $pdo,int $scanId,string $target,array $config):void{
 $q=$pdo->prepare("UPDATE scans SET status='running',started_at=NOW() WHERE id=?");$q->execute([$scanId]);
 try{
  $max=max(1,min(40,(int)($config['app']['scan_max_urls']??40)));
  $base=rtrim($target,'/');$queue=[$base];$seen=[];$findings=0;
  while($queue && count($seen)<$max){
   $url=array_shift($queue);if(isset($seen[$url]))continue;$seen[$url]=true;
   $res=safe_fetch($url,$config);
   if(!$res['ok']){save_finding($pdo,$scanId,'Unable to retrieve URL','info','availability',$url,'The scanner could not retrieve this URL: '.$res['error'],'Verify that the URL is reachable and that the server permits the scanner user agent.');$findings++;continue;}
   $h=$res['headers'];$status=$res['status'];
   if($status>=500){save_finding($pdo,$scanId,'Server error response','low','availability',$url,'The server returned HTTP '.$status.'.','Review server logs and error handling; confirm the response does not disclose sensitive information.');$findings++;}
   $checks=[
    'strict-transport-security'=>['Missing HSTS header','medium','Configure Strict-Transport-Security on HTTPS sites after confirming all subdomains support HTTPS.'],
    'content-security-policy'=>['Missing Content Security Policy','medium','Define a restrictive Content-Security-Policy appropriate to the application.'],
    'x-content-type-options'=>['Missing X-Content-Type-Options','low','Set X-Content-Type-Options: nosniff.'],
    'referrer-policy'=>['Missing Referrer-Policy','low','Set a privacy-conscious Referrer-Policy such as strict-origin-when-cross-origin.'],
    'permissions-policy'=>['Missing Permissions-Policy','info','Set a Permissions-Policy to disable browser features the site does not need.']
   ];
   foreach($checks as $key=>$meta) if(!isset($h[$key]) && !($key==='strict-transport-security' && parse_url($url,PHP_URL_SCHEME)!=='https')){
    save_finding($pdo,$scanId,$meta[0],$meta[1],'security_headers',$url,'The response did not include the '.$key.' header. This is an informational configuration observation, not proof of an exploitable vulnerability.',$meta[2]);$findings++;
   }
   $server=$h['server']??'';if($server!==''){save_finding($pdo,$scanId,'HTTP server banner disclosed','info','information_disclosure',$url,'The response disclosed a Server header: '.$server,'Consider minimizing server banner details. Do not remove headers required for normal operation.',$server);$findings++;}
   $setCookie=$h['set-cookie']??'';if($setCookie!==''){
    if(stripos($setCookie,'httponly')===false){save_finding($pdo,$scanId,'Cookie missing HttpOnly attribute','low','cookie_security',$url,'At least one observed Set-Cookie header did not contain HttpOnly.','Set HttpOnly on session cookies that do not need JavaScript access.',$setCookie);$findings++;}
    if(stripos($setCookie,'secure')===false && parse_url($url,PHP_URL_SCHEME)==='https'){save_finding($pdo,$scanId,'Cookie missing Secure attribute','medium','cookie_security',$url,'An observed cookie on an HTTPS response did not include Secure.','Set Secure on cookies sent over HTTPS.',$setCookie);$findings++;}
    if(stripos($setCookie,'samesite')===false){save_finding($pdo,$scanId,'Cookie missing SameSite attribute','low','cookie_security',$url,'An observed cookie did not declare SameSite.','Set an appropriate SameSite policy, commonly Lax, for session cookies.',$setCookie);$findings++;}
   }
   if(count($seen)==1 && parse_url($url,PHP_URL_SCHEME)==='https' && isset($res['info']['ssl_verify_result']) && (int)$res['info']['ssl_verify_result']!==0){save_finding($pdo,$scanId,'TLS certificate validation issue','high','tls',$url,'The TLS certificate could not be validated by the scanner.','Install a valid certificate and complete the certificate chain.');$findings++;}
   if(stripos($res['headers']['content-type']??'','text/html')!==false || preg_match('/<html|<!doctype html/i',$res['body'])){
    libxml_use_internal_errors(true);$dom=new DOMDocument();if(@$dom->loadHTML($res['body'])){
     foreach($dom->getElementsByTagName('a') as $a){$href=trim($a->getAttribute('href'));if($href===''||str_starts_with($href,'#')||preg_match('/^(mailto:|tel:|javascript:)/i',$href))continue;
      if(str_starts_with($href,'/'))$next=$baseOrigin=parse_url($base,PHP_URL_SCHEME).'://'.parse_url($base,PHP_URL_HOST).$href;
      elseif(preg_match('/^https?:\/\//i',$href))$next=$href;
      else $next=rtrim(dirname($url),'/').'/'.$href;
      $p=parse_url($next);$root=parse_url($base);if($p && strtolower($p['host']??'')===strtolower($root['host']??'')){$clean=($p['scheme']??'https').'://'.$p['host'].(isset($p['port'])?':'.$p['port']:'').($p['path']??'/');if(isset($p['query']))$clean.='?'.$p['query'];if(!isset($seen[$clean])&&!in_array($clean,$queue,true)&&count($seen)+count($queue)<$max)$queue[]=$clean;}
     }
    }libxml_clear_errors();
   }
  }
  $q=$pdo->prepare("UPDATE scans SET status='completed',urls_found=?,findings_count=?,completed_at=NOW() WHERE id=?");$q->execute([count($seen),$findings,$scanId]);
 }catch(Throwable $e){error_log('WebVulScan scan '.$scanId.': '.$e->getMessage());$q=$pdo->prepare("UPDATE scans SET status='failed',error_message=?,completed_at=NOW() WHERE id=?");$q->execute([mb_substr($e->getMessage(),0,490),$scanId]);}
}
