"""Generic, bounded read-only DNS/HTTPS probe for an isolated hosted runner.

No credentials, provider APIs, DNS mutation, persistent service, or arbitrary
shell input. The only output is measured public endpoint evidence. A caller
must verify the exact request, runner identity, evidence freshness and route.
"""
import concurrent.futures as cf
import hashlib, ipaddress, json, os, re, socket, ssl, subprocess, time
import http.client, uuid

GOOGLE='8.8.8.8';QUAD9='9.9.9.9';OPENDNS='208.67.222.222';CLOUDFLARE='1.1.1.1'
RESOLVERS={'independent':(GOOGLE,QUAD9,OPENDNS),'alternate':(GOOGLE,QUAD9,CLOUDFLARE)}
def now():return time.time_ns()//1_000_000
def hostname(x):
    if not isinstance(x,str) or len(x)>253 or not re.fullmatch(r'(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]\.?' ,x):raise ValueError('invalid hostname')
    return x.lower().rstrip('.')+'.'
def valid_ip(x):
    try:return ipaddress.ip_address(x).is_global and ipaddress.ip_address(x).version==4
    except ValueError:return False
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def validate(req):
    if set(req)!={'challenge','zone','authority_groups','hosts','route'} or not isinstance(req['challenge'],str) or str(uuid.UUID(req['challenge']))!=req['challenge']:raise ValueError('invalid request')
    zone=hostname(req['zone']);groups=req['authority_groups']
    if not isinstance(groups,list) or not 1<=len(groups)<=2:raise ValueError('invalid groups')
    authorities=[]
    for g in groups:
        if set(g)!={'names','resolver'} or g['resolver'] not in RESOLVERS or not isinstance(g['names'],list) or not 1<=len(g['names'])<=2:raise ValueError('invalid group')
        for n in g['names']:authorities.append(hostname(n))
    if len(authorities)!=len(set(authorities)):raise ValueError('duplicate nameserver')
    hosts=req['hosts']
    if not isinstance(hosts,list) or not 1<=len(hosts)<=2:raise ValueError('invalid hosts')
    for h in hosts:
        if set(h)!={'hostname','path','method','resolver','contains'} or h['method'] not in ('HEAD','GET') or h['resolver'] not in RESOLVERS:raise ValueError('invalid host entry')
        hostname(h['hostname'])
        if not isinstance(h['path'],str) or not re.fullmatch(r'/[\x21-\x7e]{0,200}',h['path']) or h['path'].startswith('//') or '\\' in h['path']:raise ValueError('invalid path')
        if not isinstance(h['contains'],str) or len(h['contains'])>100 or (h['contains'] and h['method']!='GET'):raise ValueError('invalid content marker')
    route=req['route']
    if route is not None:
        if len(groups)!=2 or set(route)!={'name','ttl','target','delegation'} or type(route['ttl']) is not int or not 60<=route['ttl']<=86400:raise ValueError('invalid route')
        rn=hostname(route['name'])
        if not rn.endswith('.'+zone) or set(map(hostname,route['delegation']))!=set(map(hostname,groups[0]['names'])):raise ValueError('invalid route delegation')
        hostname(route['target'])
    return zone,groups,hosts,route,authorities

def query(server,name,kind,authoritative=False):
    if not valid_ip(server):return None
    args=['dig','@'+server,name,kind,'+norecurse' if authoritative else '+recurse','+nocookie','+time=2','+tries=1','+noall','+comments','+answer','+authority']
    try:
        p=subprocess.run(args,capture_output=True,text=True,timeout=4,check=False)
        if p.returncode or len(p.stdout)>32768 or 'status: NOERROR,' not in p.stdout:return None
        flags=re.search(r'flags:\s*([^;]+);',p.stdout)
        if not flags or 'tc' in flags.group(1).split():return None
        section=None;rows=[]
        for line in p.stdout.lower().splitlines():
            if line.startswith(';; answer section:'):section='answer'
            elif line.startswith(';; authority section:'):section='authority'
            elif line and not line.startswith(';') and section:
                a=line.split()
                if len(a)>=5 and a[1].isdigit() and a[2]=='in':rows.append((section,a[0],int(a[1]),a[3],tuple(a[4:])))
        return {'aa':'aa' in flags.group(1).split(),'rows':rows}
    except (OSError,subprocess.SubprocessError,ValueError):return None

def rows(r,owner,kind,sections=('answer',)):
    return [x for x in (r or {}).get('rows',[]) if x[0] in sections and x[1]==owner and x[3]==kind]
def resolve(name,policy,ask=query):
    def sample(server):
        r=ask(server,name,'A',False);seen=set();owner=name
        for _ in range(9):
            if owner in seen:return set()
            seen.add(owner);cn={x[4][0] for x in rows(r,owner,'cname') if len(x[4])==1};aa={x[4][0] for x in rows(r,owner,'a') if len(x[4])==1}
            if cn:
                if len(cn)!=1 or aa:return set()
                owner=next(iter(cn));continue
            return {a for a in aa if valid_ip(a)}
        return set()
    answers={s:sample(s) for s in RESOLVERS[policy]}
    def common(a):return {ip for ips in a.values() for ip in ips if sum(ip in v for v in a.values())>=2}
    if policy=='alternate' and (not answers[CLOUDFLARE] or not common(answers)):
        answers={GOOGLE:answers[GOOGLE],QUAD9:answers[QUAD9],OPENDNS:sample(OPENDNS)}
    return sorted(common(answers)),sum(bool(x) for x in answers.values())>=2

def get_https(host,ips):
    # Connect to independently validated public IPv4 only. TLS uses the
    # requested hostname for SNI/certificate verification. No redirect.
    name=hostname(host['hostname']).rstrip('.')
    for ip in ips[:2]:
        try:
            sock=socket.create_connection((ip,443),timeout=4)
            with ssl.create_default_context().wrap_socket(sock,server_hostname=name) as s:
                s.settimeout(4)
                request=f"{host['method']} {host['path']} HTTP/1.1\r\nHost: {name}\r\nUser-Agent: IndependentReadOnlyProbe/1.0\r\nConnection: close\r\nCache-Control: no-cache\r\nAccept-Encoding: identity\r\n\r\n"
                s.sendall(request.encode('ascii'));r=http.client.HTTPResponse(s);r.begin()
                if r.status!=200:continue
                marker=host['contains'].encode();return not marker or marker in r.read(262144)
        except (OSError,ssl.SSLError,http.client.HTTPException,ValueError):pass
    return False

def observe(req,ask=query,https=get_https,clock=now):
    zone,groups,hosts,route,authorities=validate(req);start=clock()
    with cf.ThreadPoolExecutor(max_workers=12) as pool:
        ns={hostname(n):pool.submit(resolve,hostname(n),g['resolver'],ask) for g in groups for n in g['names']}
        hs=[pool.submit(resolve,hostname(h['hostname']),h['resolver'],ask) for h in hosts]
        addresses={n:j.result()[0][:4] for n,j in ns.items()}
        jobs={(n,ip,t):pool.submit(ask,ip,zone if t!='CNAME' else hostname(route['name']),t,True) for n in authorities for ip in addresses[n] for t in (('NS','SOA','CNAME') if route and n in list(map(hostname,groups[1]['names'])) else ('NS','SOA'))}
        web=[pool.submit(https,h,j.result()[0]) for h,j in zip(hosts,hs)]
        ans={k:v.result() for k,v in jobs.items()}
        direct={};route_votes=[]
        for n in authorities:
            good=[]
            for ip in addresses[n]:
                nsr=ans[n,ip,'NS'];soa=ans[n,ip,'SOA'];nr=rows(nsr,zone,'ns');sr=rows(soa,zone,'soa')
                if not (nsr and soa and nsr['aa'] and soa['aa'] and len(nr)==len(authorities) and {v[4][0] for v in nr if len(v[4])==1}==set(authorities) and len(sr)==1 and len(sr[0][4])==7):continue
                good.append(ip)
            direct[n]=bool(good)
            if route and n in list(map(hostname,groups[1]['names'])):
                votes=set()
                for ip in good:
                    r=ans[n,ip,'CNAME'];rn=hostname(route['name']);cn=rows(r,rn,'cname');deleg=rows(r,rn,'ns',('answer','authority'))
                    choice=None
                    if r and r['aa'] and len(cn)==1 and cn[0][4]==(hostname(route['target']),) and cn[0][2]==route['ttl'] and not deleg:choice='backup'
                    if not cn and len(deleg)==len(route['delegation']) and {x[4][0] for x in deleg if len(x[4])==1}==set(map(hostname,route['delegation'])) and all(x[2]==route['ttl'] for x in deleg):choice='primary'
                    votes.add(choice)
                route_votes.append(votes)
        route_value=next(iter(route_votes[0])) if route_votes and len(route_votes[0])==1 and all(v==route_votes[0] for v in route_votes) else None
        groups_ok=[all(direct[hostname(n)] for n in g['names']) for g in groups]
        web_ok=[j.result() is True for j in web];quorum=[j.result()[1] is True for j in hs]
    end=clock()
    if not 0<=end-start<=25000:raise ValueError('probe freshness exceeded')
    return {'schema':1,'challenge':req['challenge'],'request_sha256':hashlib.sha256(canonical(req)).hexdigest(),'started_ms':start,'observed_ms':end,'authority_groups_ok':groups_ok,'direct_authorities':direct,'https_ok':web_ok,'resolver_quorum':quorum,'route':route_value}

def main():
    raw=os.environ['PROBE_REQUEST']
    if len(raw)>3500:raise ValueError('request too large')
    req=json.loads(raw);report=observe(req)
    # Public workflow logs contain no credentials, private configuration or
    # token. Use only public DNS names and public URL paths in inputs.
    print('INDEPENDENT_PROBE_REPORT '+json.dumps(report,sort_keys=True,separators=(',',':')),flush=True)
    if not all(report['authority_groups_ok']+report['https_ok']+report['resolver_quorum']) or (req['route'] is not None and report['route'] is None):raise SystemExit(1)
if __name__=='__main__':main()
