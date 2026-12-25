from pathlib import Path
import gzip,struct,hashlib,json,bisect,concurrent.futures,shutil,zlib
repo=Path(".")
out=Path(".")
old=json.loads((repo/'feed.json').read_text())
assert old['version_code']==2024702486
def sha(data):return hashlib.sha256(data).digest()
def parse(blob):
 b=gzip.decompress(blob)
 magic,size,end=struct.unpack_from('>4sQQ',b)
 assert magic==b'LUP1'
 p=84;pos=0;ops=[]
 while p<len(b):
  k,n=struct.unpack_from('>BI',b,p);p+=5
  assert n>0 and k in (0,1)
  if k:op=b[p:p+n];p+=n
  else:op=struct.unpack_from('>Q',b,p)[0];p+=8;assert op+n<=size
  ops.append((pos,n,op));pos+=n
 assert pos==end and p==len(b)
 return b[:84],ops
new=out/'luatok-2024702486-2024702487.luapatch'
nh,steps=parse(new.read_bytes())
assert sha(new.read_bytes()).hex()=='0a28fcf63e44423aa06ee79d7294dd4627d1dc7606f0218b3bd020bb27f94d14'
def record(path,v):
 return dict(url=path.name,bytes=path.stat().st_size,sha256=sha(path.read_bytes()).hex(),**{'from':v})
def make(row):
 v=row['from'];blob=(repo/row['url']).read_bytes()
 assert sha(blob).hex()==row['sha256']
 h,ops=parse(blob)
 assert h[52:]==nh[20:52] and h[12:20]==nh[4:12]
 loc=[a for a,n,t in ops]
 result=out/f'luatok-{v}-2024702487.luapatch'
 with gzip.GzipFile(str(result),'wb',compresslevel=2,mtime=0) as f:
  f.write(h[:12]+nh[12:20]+h[20:52]+nh[52:])
  for start,n,x in steps:
   if isinstance(x,bytes):
    f.write(struct.pack('>BI',1,n));f.write(x)
    continue
   j=bisect.bisect_right(loc,x)-1
   while n:
    a,l,t=ops[j];d=x-a;count=min(l-d,n)
    assert count>0 and d>=0
    if isinstance(t,bytes):
     f.write(struct.pack('>BI',1,count));f.write(t[d:d+count])
    else:f.write(struct.pack('>BIQ',0,count,t+d))
    start+=count;x+=count;n-=count;j+=1
 assert result.stat().st_size<96*1024**2
 header,check=parse(result.read_bytes())
 assert header[20:52]==h[20:52] and header[52:]==nh[52:]
 assert sha(gzip.decompress(result.read_bytes())).hex()==verified[str(v)]
 print(v,flush=True)
 return record(result,v)
verified={"2024702421": "f38acdf036b7d9e02bcef24df8f3f4921536e5ac783eab0783421d859dd3b5ba", "2024702422": "b87a2c7b8ac3227346b66be33e30bea701dfd6d552b2781e5deb89beab3dee05", "2024702424": "30c283e437882463f4a180262e0de740cb5ce733dfbb4f5e0d20edfb665ce27f", "2024702425": "5551edee53452cc5c2196369bb440b06a94ffb5d3e5720a08b0225de15a24b43", "2024702426": "c27213b7e9dd2f617bf61aca4346f504664a2667774d7b0ee312a7cb4b64385e", "2024702427": "ff9e9e02b1181a5b85b7e545724f83dfe6dc58e15aaae5fb18ce3b4966dcf631", "2024702428": "e9ce2a6a8c733d515754101f1279504330eaaf9ac03737019d6f3770666b7050", "2024702429": "35fc754c40bd3cb4b305c08a73eac68ed38c7f229c751c4385dc414284666162", "2024702430": "2a90fafd431251bb4521d6450cdccde5ea17f35b7e6c2b7e13322d848a773f6c", "2024702431": "4a20de0fb76216ecab24d2e377d9aa9f8d23ad2e53f344d91101cad88b72b2c4", "2024702432": "668a96b9a6b2964db47d0682d575847429de70739e69d720d450e84ebcb12b95", "2024702433": "3b91de98c01ef367283fe50b341f6f903f949d192d17aae3e2f119024e296397", "2024702434": "8abde3859ff58c043fd57b503e283816e71ce665ac68789dd690c284bfa94e14", "2024702435": "abcc4d2a22de9aac3249685aa33b5035929ea984dcfdb5012c2ead98e5bda777", "2024702436": "bb6dccca9893b4471f369febc2fd8cec23098dda733da3dd12f9da686190c5f6", "2024702437": "e735c9f0ea2dab817c6d7de241aa77c7f9d8ef46a7f4a3effee348e4ff817f86", "2024702438": "a3a5bc7a19607648da8fb982122bffb93e75af5b0105b77229bd090803fc7a01", "2024702439": "710aabb3ce2a8044322ca189a2a126d3c4abe39175dc2020d0b9ca7392bd8d1f", "2024702441": "856c2fcc0c87f5f81f6e3e0f0f9548b42e38309258055166f4453a8ecd539a0b", "2024702442": "d2734dd19401ac360b15b67e8ac9a5361040a9ae42df506a55cdffea3627097e", "2024702443": "e32c96bd39a7809a754f8901d6fd54f9267ca2e405c95974d58bb201c5915aa6", "2024702444": "17ab30adaa54c54f6ed22710c922c176ac818db966906f2e036a0992b8af11d5", "2024702445": "49e5ea728e983f954ff5f2225c89ad7bce7ad27e8cbaa6cbcbc6187f2faa1275", "2024702446": "8c61d5355ed146fd5887d1981b22f01472ac3424099b0d944787900b978237e6", "2024702447": "211432cb63b5302777d1e9030dbfe740ce9433d8e372e2d6528c2d7f331054e4", "2024702448": "a8f79c66111bd88611e56cd0491e35b3ec73f2113cbb1d25c4252d8689fe7917", "2024702449": "937a0deb767b25e86d80315eaedcc88c66be35f44200fd366b229ba7a0f982ee", "2024702450": "6006ba01b0c6d6b918d54baa0dbc0529ed68fbe7668c8f8c36848aee5e97685a", "2024702451": "d8541f552c55ad081964fbd0b983b7a4ba9fa9f4a134283cf98a38670bb72321", "2024702452": "7559b6b6a319d0c5a04e35aed605b1746d142d0be5842a6b1b59c584b14641ef", "2024702453": "68a42fdc4a50f8a7dc1d0b885f4b18a500e0007b7d5a98f418b45f2ccef26217", "2024702454": "f90b73f158a7789c0f91280bf173fa29d095954a759d4cdb0aaa70b09266140d", "2024702455": "5013c528b3e072a66613f5421bf7d8548ab125418541e2dcc2441ff457f65e2f", "2024702456": "143f756991262b6f800c165ca2021d9afd012a2ae97fef2ff41921b919e9d7ef", "2024702457": "8f322e4c1d93c59700c9b627980b30faf7b0cf9d9ec07a9cb2af8bb4b3a223ec", "2024702458": "e33d48b59cfa43d5adb06c34d6bebac80e3891d9b82fc973572c4639805fe0bc", "2024702459": "216cf7c107c2d6394b670c37385e87a8c8d0f3edb631f24e0d607a62bf5661db", "2024702460": "d5639a04bb5c39a811257d4a3b89c595df0bbbf957db1bc110f157a6627747fc", "2024702461": "2f709c7e31924f44ec9ad09de73be9cae9b3aaa7d02e1d7446a98706aaa94b57", "2024702462": "d3388f81e4a6041a9737ec18cbe6d253912edd4e5dc65f057c9566d6982c7051", "2024702463": "c0c93337ee4e03b20b4e68fd718182ad0569d24fd7efa82a468ed5f93937f70b", "2024702464": "8d8d3e9b8cfcd322c9b321a1e280756150cfcde05677ca7d2ac892ecc46d9478", "2024702465": "678a86ce761658669a4a172dae23180623f51042dbd4bc2ab07edd73c26032d5", "2024702466": "cf05fd1e4d8d8bb83768183af051948724176cdae65c9b38d70319b3dd116da2", "2024702467": "98454bfab582ff352c4b9ca4c1ebe14ec193866facf9b053a8548e13e2fc349e", "2024702468": "cb78a9e8a9a249aa9173fab990cfd55c9c17e6282f5d8e136871d5d844c27e1e", "2024702469": "bb94e4b8d6049d5bcf520b9dac9e1bc6b0b25cd2b7f696e2b4ac1689d8cd7a1c", "2024702470": "f6a0b9e2ceb8d432951f2cf7e56155714088f2845f511ebf5545a9ba51a65a17", "2024702471": "ad29d7645d4b190debb541a399b95bb2f2ca83bcaeabd07468b5d4d466b60ab4", "2024702472": "ecb786b1cf749d00d1f28b979bb6b3a0339e5bc1b2eb93ba83b8c827b398be72", "2024702473": "9e9a596c177d340aabe0b05b716a68fa275281f30ee950ba325f2dc4f5d12006", "2024702474": "cb7ec4459aa174704220d56a5fbccef6b2aca08f4ed0d6103477f1eb0d9295ed", "2024702475": "085e0137d77bb38393f6da91c570db19f09ea151be632157e61618ecf7451c98", "2024702476": "93ca3f5894693d23f5030abf497a76a0bde94078a7c0ba22cae9c04e0711f8f6", "2024702477": "935fd2b7457c17bd39cc98a2a32b1eec25941086dfdb611603129fba3823132d", "2024702478": "3de69b27e71143f4eac075a2bc4fe856dcca47c50fca22ce210c1bb048274a39", "2024702479": "c5a7eab66d3e5f98906f196fce9ce5645a8ec49e6dd6d881a854026243c83e9f", "2024702480": "f246b1b60f68e695c5f5a750b28f4ee27739c297e14d6f678d393609579371d8", "2024702481": "ff7333bababaff3dcd8279715208b54312b0e2fd478394b2afe9bdfe06f3da24", "2024702482": "1f97d8c1ee69ab47634a1d53738435a3eea68503fb0617b4c1b954bd10e6fd46", "2024702483": "90e4111cd1f84a2b46a5fbe3fb123103cee7023292d659345a5d9a2236fc47c4", "2024702484": "dfd4a64b3f997732915da0c4b53e6a25ad281691197c2c33d719e0ebe773e75f", "2024702485": "b46dcb8690a5617b004d2d41854370dc85743331cbda773fa64ec91f6ce72349", "2024702486": "04feb280dff482b771ccc9fdd73462ab51ae52518cc83c7aca136f77e25d6c64"}
with concurrent.futures.ThreadPoolExecutor(3) as pool:
 rows=[record(new,2024702486)]+list(pool.map(make,old['patches']))
assert len(rows)==len(set(r['from'] for r in rows))==64
(out/'feed.json').write_text(json.dumps(dict(version_code=2024702487,patches=rows),indent=2)+'\n')
print('verified',len(rows))

import subprocess
def git(*args):
 subprocess.run(['git',*args],check=True)
git('config','user.name','LuaTok Release')
git('config','user.email','luatok-release@users.noreply.github.com')
for i in range(0,64,16):
 paths=[row['url'] for row in rows[i:i+16]]
 if i==48:paths.append('feed.json')
 git('add','--',*paths)
 git('commit','-m','Publish LuaTok year recap 2024702487 (%s/4)'%(i//16+1))
 git('push','origin','HEAD:refs/heads/luatok-ready-2487')

