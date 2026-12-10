import copy
import hashlib
import ipaddress
import json
import re
import socket
import statistics
import subprocess
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, unquote
import uuid

OUT = Path('public')
WORKERS = 20
MAX_NODES = 10
YOUTUBE_MAX_NODES = 5
MIN_MBPS = 1.5
SPEED_BYTES = 2000000
SPEED_URL = f"https://speed.cloudflare.com/__down?bytes={SPEED_BYTES}"
MAX_CANDIDATES = 3000
MAX_LATENCY = 4000
YOUTUBE_MAX_LATENCY = 5000
PROBE_URL = 'https://www.gstatic.com/generate_204'
YOUTUBE_URL = 'https://www.youtube.com/generate_204'
GEO_URL = 'https://www.cloudflare.com/cdn-cgi/trace'
PROTOCOLS = {'vless', 'vmess', 'trojan', 'shadowsocks'}
COUNTRIES = {'DE':'Германия','NL':'Нидерланды','FI':'Финляндия','EE':'Эстония','LT':'Литва','PL':'Польша','GB':'Великобритания','US':'США','FR':'Франция','SE':'Швеция','LV':'Латвия','CH':'Швейцария','AT':'Австрия','CZ':'Чехия','CA':'Канада','JP':'Япония','SG':'Сингапур'}


def masked_vless(link):
    """Convert the supported raw TCP VLESS subset without dropping FinalMask."""
    u = urlsplit(link)
    if u.scheme != 'vless' or not u.hostname or not u.port or not u.username:
        raise ValueError('not_vless')
    q = parse_qs(u.query, keep_blank_values=True)
    if any(len(v) != 1 for v in q.values()):
        raise ValueError('duplicate_parameter')
    def get(k, default=''):
        return q.get(k, [default])[0]
    if not get('fm'):
        raise ValueError('no_finalmask')
    if get('type', 'tcp') not in ('tcp', 'raw') or get('headerType', 'none') != 'none':
        raise ValueError('unsupported_transport')
    allowed = {'encryption','flow','fm','pbk','security','sid','sni','type','fp','spx','pqv','alpn','headerType'}
    if set(q) - allowed:
        raise ValueError('unsupported_parameter')
    mask = json.loads(get('fm'))
    if not isinstance(mask, dict) or not mask.get('tcp'):
        raise ValueError('invalid_finalmask')
    # Preserve the complete original mask, including multiple masks and ranges.
    security = get('security', 'none')
    stream = {'network':'raw','security':security,'finalmask':mask}
    if security == 'reality':
        if not get('pbk') or not get('sni'):
            raise ValueError('missing_reality_parameters')
        stream['realitySettings'] = {'serverName':get('sni'), 'publicKey':get('pbk'), 'fingerprint':get('fp','chrome'), 'shortId':get('sid'), 'spiderX':get('spx','/')}
        if get('pqv'):
            stream['realitySettings']['mldsa65Verify'] = get('pqv')
    elif security == 'tls':
        stream['tlsSettings'] = {'serverName':get('sni',u.hostname),'fingerprint':get('fp','chrome'),'allowInsecure':False}
        if get('alpn'):
            stream['tlsSettings']['alpn'] = get('alpn').split(',')
    elif security != 'none':
        raise ValueError('unsupported_security')
    user = {'id':str(uuid.UUID(unquote(u.username))), 'encryption':get('encryption','none')}
    if get('flow'):
        user['flow'] = get('flow')
    node = {'protocol':'vless','settings':{'vnext':[{'address':u.hostname,'port':u.port,'users':[user]}]},'streamSettings':stream}
    return node, unquote(u.fragment) or 'VLESS FinalMask'


def endpoints(node):
    s = node.get('settings', {})
    return s.get('vnext') or s.get('servers') or []


def public_endpoint(node):
    try:
        return bool(endpoints(node)) and all(
            all(ipaddress.ip_address(a[4][0]).is_global for a in socket.getaddrinfo(s['address'], None, type=socket.SOCK_STREAM))
            for s in endpoints(node))
    except Exception:
        return False


def config(name, nodes, auto=False, port=10808, probe_url=PROBE_URL, testing=False):
    assert nodes
    result = {'remarks':name,'log':{'loglevel':'warning'},'inbounds':[
        {'tag':'socks','listen':'127.0.0.1','port':port,'protocol':'socks','settings':{'auth':'noauth','udp':True}}],
        'outbounds':copy.deepcopy(nodes)+[{'tag':'block','protocol':'blackhole'}]}
    if not testing:
        result['inbounds'].append({'tag':'http','listen':'127.0.0.1','port':10809,'protocol':'http','settings':{}})
    if auto:
        result['observatory'] = {'subjectSelector':['proxy-'],'probeURL':probe_url,'probeInterval':'30s','enableConcurrency':True}
        result['routing'] = {'domainStrategy':'AsIs','balancers':[{'tag':'auto','selector':['proxy-'],'fallbackTag':nodes[0]['tag'],'strategy':{'type':'leastPing'}}], 'rules':[{'type':'field','network':'tcp,udp','balancerTag':'auto'}]}
    return result


def curl(port, url, timeout, body=False):
    args = ['curl','--silent','--show-error','--noproxy','','--max-time',str(timeout),'--socks5-hostname',f'127.0.0.1:{port}']
    args += ['--fail','--max-filesize','16384'] if body else ['--output','/dev/null','--write-out','%{http_code} %{time_total}']
    try:
        r = subprocess.run(args+[url],capture_output=True,text=True,timeout=timeout+2)
        return r.stdout if r.returncode == 0 else None
    except Exception:
        return None


def probe(port,url,timeout,limit):
    values=[]
    for _ in range(2):
        parts=(curl(port,url,timeout) or '').split()
        if len(parts)!=2 or parts[0]!='204':
            return None
        values.append(float(parts[1])*1000)
    ms=round(statistics.median(values))
    return ms if ms<=limit else None


def speed_test(port):
    try:
        r = subprocess.run([
            'curl','--silent','--show-error','--fail','--noproxy','',
            '--socks5-hostname',f'127.0.0.1:{port}',
            '--max-time','12','--max-filesize',str(SPEED_BYTES),
            '--output','/dev/null','--write-out','%{http_code} %{size_download} %{speed_download}',
            SPEED_URL],capture_output=True,text=True,timeout=14)
        code,size,speed=r.stdout.split()
        if r.returncode or code!='200' or int(size)!=SPEED_BYTES:
            return None
        return float(speed)*8/1000000
    except Exception:
        return None


def check(item):
    key,node=item
    process=None
    try:
        if not public_endpoint(node):
            return key,None,None,None,'endpoint'
        with socket.socket() as s:
            s.bind(('127.0.0.1',0))
            port=s.getsockname()[1]
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'config.json'
            path.write_text(json.dumps(config('test',[node],port=port,testing=True)),encoding='utf-8')
            process=subprocess.Popen(['xray','run','-c',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            for _ in range(30):
                if process.poll() is not None:
                    return key,None,None,None,'xray_start'
                try:
                    with socket.create_connection(('127.0.0.1',port),timeout=.1):
                        break
                except OSError:
                    time.sleep(.1)
            else:
                return key,None,None,None,'startup_timeout'
            ms=probe(port,PROBE_URL,6,MAX_LATENCY)
            yt=probe(port,YOUTUBE_URL,8,YOUTUBE_MAX_LATENCY)
            if yt is not None:
                # Require a full HTTPS download, not only a 204 response.
                if node.get('streamSettings',{}).get('network') == 'grpc':
                    yt=None
                else:
                    mbps=speed_test(port)
                    if mbps is None or mbps < MIN_MBPS:
                        yt=None
            country=None
            if ms is not None or yt is not None:
                trace=curl(port,GEO_URL,6,body=True) or ''
                match=re.search(r'^loc=([A-Z]{2})\s*$',trace,re.M)
                if match and match[1]!='XX':
                    country=match[1]
            return key,ms,yt,country,'ok' if ms is not None or yt is not None else 'probe_failed'
    except Exception:
        return key,None,None,None,'exception'
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill(); process.wait()


def write_json(name,data):
    (OUT/name).write_text(json.dumps(data,ensure_ascii=False),encoding='utf-8')


def main():
    OUT.mkdir(exist_ok=True)
    source=json.loads(Path('profiles.json').read_text(encoding='utf-8'))
    nodes={}; groups={'white':{},'black':{}}
    raw_links={}; raw_masks={}; parse_errors=Counter()
    for group in groups:
        found=skipped=0
        for profile in source[group]:
            for original in profile.get('outbounds',[]):
                if original.get('protocol') not in PROTOCOLS: continue
                found+=1
                node=copy.deepcopy(original)
                if node.get('proxySettings') or node.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy') or not endpoints(node):
                    skipped+=1; continue
                name=node.pop('remarks',None) or node.get('tag') or 'VPN'
                node.pop('tag',None)
                key=hashlib.sha256(json.dumps(node,sort_keys=True).encode()).hexdigest()
                node['tag']='proxy-'+key[:16]
                nodes.setdefault(key,node)
                groups[group].setdefault(key,name)
        raw_count = 0
        raw_file = OUT / f'{group}.txt'
        if raw_file.exists():
            for link in raw_file.read_text(encoding='utf-8-sig').splitlines():
                link = link.strip()
                if not link.startswith('vless://'):
                    continue
                if not re.search(r'[?&]fm=', link.split('#',1)[0]):
                    continue
                raw_masks.setdefault(link.split('#',1)[0], link)
                try:
                    node, name = masked_vless(link)
                except ValueError as exc:
                    reason = str(exc)
                    # No credentials or raw links in Actions logs.
                    parse_errors[reason if reason in {'unsupported_parameter','unsupported_transport','unsupported_security','invalid_finalmask','missing_reality_parameters','duplicate_parameter'} else 'invalid_link'] += 1
                    continue
                except Exception:
                    parse_errors['invalid_link'] += 1
                    continue
                key = hashlib.sha256(json.dumps(node,sort_keys=True).encode()).hexdigest()
                node['tag'] = 'proxy-' + key[:16]
                nodes.setdefault(key,node)
                raw_links.setdefault(key,link)
                groups[group].setdefault(key,name)
                raw_count += 1
        print(f'{group}: found={found}, skipped={skipped}, raw_finalmask={raw_count}, unique={len(groups[group])}',flush=True)
    print('FinalMask import:',len(raw_links),'parse errors:',dict(parse_errors),flush=True)
    # Publish native links verbatim for phone-side tests (not marked as checked).
    (OUT/'finalmask.txt').write_text('\n'.join(raw_masks.values()),encoding='utf-8')
    queue=[]; seen=set(); white=list(groups['white']); black=list(groups['black'])
    # Ensure original masked candidates are checked before the general limit.
    for key in raw_links:
        queue.append((key,nodes[key])); seen.add(key)
    for i in range(max(len(white),len(black))):
        for keys in (white,black):
            if i<len(keys) and keys[i] not in seen:
                key=keys[i]; seen.add(key); queue.append((key,nodes[key]))
    queue=queue[:MAX_CANDIDATES]
    alive={}; youtube={}; geo={}; errors=Counter()
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures=[pool.submit(check,item) for item in queue]
        for i,f in enumerate(as_completed(futures),1):
            key,ms,yt,country,status=f.result()
            if ms is not None: alive[key]=ms
            if yt is not None: youtube[key]=yt
            if country: geo[key]=country
            errors[status]+=1
            if i%25==0 or i==len(queue): print(f'Checked {i}/{len(queue)} | Internet: {len(alive)} | YouTube: {len(youtube)}',flush=True)
    print('Diagnostics:',dict(errors),flush=True)
    print('FinalMask results:', 'internet=',len(set(raw_links)&set(alive)), 'youtube=',len(set(raw_links)&set(youtube)),flush=True)
    for file, passed in (('finalmask-checked.txt',set(alive)|set(youtube)),('youtube-native.txt',set(youtube))):
        (OUT/file).write_text('\n'.join(raw_links[k] for k in raw_links if k in passed),encoding='utf-8')
    if not alive and not youtube: raise RuntimeError('No working servers. Keep old website.')
    groups['all']={**groups['white'],**groups['black']}
    titles={'all':'⚡ Автоподбор','white':'⚪ Белые списки','black':'⚫ Чёрные списки'}
    ranked={g:sorted((k for k in members if k in alive),key=alive.get) for g,members in groups.items()}
    yt_ranked=sorted(youtube,key=youtube.get)
    def auto(title,keys,url=PROBE_URL):
        selected=keys[:YOUTUBE_MAX_NODES if url==YOUTUBE_URL else MAX_NODES]
        return config(f'{title} ({len(selected)})',[nodes[k] for k in selected],True,probe_url=url)
    def single(k,ms):
        return config(f'[{ms} ms] {geo.get(k, "??")} | {groups["all"][k]}',[nodes[k]])
    cards=[]
    def card(title,file,count,extra=''):
        button=f'<button onclick="copy(\'{file}\')">Копировать подписку</button>' if count else '<p>Нет проверенных серверов</p>'
        cards.append(f'<section><h2>{title}</h2><p>Рабочих: {count}</p>{button}{extra}</section>')
    country_codes=sorted(set(COUNTRIES)|set(geo.values()))
    country_profiles=[]; country_stats={}
    for code in country_codes:
        keys=[k for k in ranked['all'] if geo.get(k)==code]
        ykeys=[k for k in yt_ranked if geo.get(k)==code]
        title=COUNTRIES.get(code,code)
        profiles=[]
        if keys:
            p=auto(title+' | Автоподбор',keys); profiles.append(p); country_profiles.append(p)
        if ykeys: profiles.append(auto(title+' | YouTube',ykeys,YOUTUBE_URL))
        profiles.extend(single(k,alive[k] if k in alive else youtube[k]) for k in dict.fromkeys(keys+ykeys))
        file=f'country-{code.lower()}-happ.json'
        write_json(file,profiles)
        country_stats[code]={'internet':len(keys),'youtube':len(ykeys)}
    for group,keys in ranked.items():
        profiles=[]
        if keys: profiles.append(auto(titles[group],keys))
        ykeys=[k for k in yt_ranked if k in groups[group]]
        if ykeys: profiles.append(auto('🔴 YouTube | Автоподбор',ykeys,YOUTUBE_URL))
        if group=='all':
            for other in ('white','black'):
                if ranked[other]: profiles.append(auto(titles[other],ranked[other]))
            profiles.extend(country_profiles)
        profiles.extend(single(k,alive[k] if k in alive else youtube[k]) for k in dict.fromkeys(keys+ykeys))
        write_json(f'{group}-happ.json',profiles)
        if not keys: print('WARNING: No working internet servers in '+group,flush=True)
    write_json('youtube-happ.json',([auto('🔴 YouTube | Автоподбор',yt_ranked,YOUTUBE_URL)] if yt_ranked else [])+[single(k,youtube[k]) for k in yt_ranked])
    card('🔴 YouTube','youtube-happ.json',len(yt_ranked))
    cards.append(f'<section><h2>FinalMask — исходные ссылки для Happ</h2><p>Кандидатов без проверки: {len(raw_masks)}</p><button onclick="copy(\'finalmask.txt\')">Копировать подписку</button></section>')
    card('FinalMask — прошли проверку GitHub','finalmask-checked.txt',len(set(raw_links)&(set(alive)|set(youtube))))
    card('YouTube — исходные ссылки','youtube-native.txt',len(set(raw_links)&set(youtube)))
    for group in ('all','white','black'):
        count=len(set(ranked[group])|{k for k in yt_ranked if k in groups[group]})
        card(titles[group],f'{group}-happ.json',count,f'<p>Общий тест: {len(ranked[group])}</p><p><a href="{group}.txt">TXT</a> · <a href="{group}-base64.txt">Base64</a></p>')
    cards.append('<h2>Подписки по странам</h2>')
    for code in country_codes:
        s=country_stats[code]
        card(COUNTRIES.get(code,code),f'country-{code.lower()}-happ.json',len({k for k in set(alive)|set(youtube) if geo.get(k)==code}),f'<p>Интернет: {s["internet"]} · YouTube: {s["youtube"]}</p>')
    cards.append('<h2>Tor Bridges</h2>')
    for name in ('TOP100','ALL','VANILLA','OBFS4','WEBTUNNEL'):
        file=f'TOR_BRIDGES_{name}.txt'
        if (OUT/file).exists(): card(name,file,1)
    updated=datetime.now(timezone.utc).strftime('%d.%m.%Y %H:%M UTC')
    write_json('stats.json',{'updated':updated,'checked':len(queue),'working':len(alive),'youtube':len(youtube),'white':len(ranked['white']),'black':len(ranked['black']),'countries':country_stats,'diagnostics':dict(errors),'finalmask':{'imported':len(raw_links),'internet':len(set(raw_links)&set(alive)),'youtube':len(set(raw_links)&set(youtube)),'parse_errors':dict(parse_errors)}})
    page='''<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>VPN Auto 4.2</title><style>body{background:#10131b;color:#eee;font:16px Arial;max-width:700px;margin:30px auto;padding:18px}section{background:#202633;padding:20px;border-radius:16px;margin:15px 0}button{background:#456cf5;color:white;padding:14px;border:0;border-radius:10px;width:100%;cursor:pointer}a{color:#aabbff}</style><h1>VPN Auto 4.2</h1>'''
    page+=f'<p>{updated} · Проверено: {len(queue)} · Интернет: {len(alive)} · YouTube: {len(youtube)}</p>'+''.join(cards)
    page+='''<p>Страна определяется по выходному IP через Cloudflare. Проверки GitHub не гарантируют доступность у вашего оператора. TXT и Tor не проверяются. YouTube: HTTPS и загрузка 2 МБ с Cloudflare не медленнее 1,5 Мбит/с; это не тест видеопотока Googlevideo.</p><p><a href="stats.json">Статистика</a> · <a href="https://github.com/igareck/vpn-configs-for-russia">Источник</a></p><script>async function copy(file){await navigator.clipboard.writeText(new URL(file,location.href).href);alert('Ссылка скопирована!')}</script></html>'''
    (OUT/'index.html').write_text(page,encoding='utf-8')
    print('VPN Auto 4.2 generated successfully',flush=True)

if __name__=='__main__':
    main()
