from pathlib import Path
import gzip,struct,hashlib,json,bisect,concurrent.futures,shutil,zlib
repo=Path(".")
out=Path(".")
old=json.loads((repo/'feed.json').read_text())
assert old['version_code']==2024702487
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
new=out/'luatok-2024702487-2024702488.luapatch'
nh,steps=parse(new.read_bytes())
assert sha(new.read_bytes()).hex()=='eee2e9502e8ff64366a1f15d187ffce98ea8a2edcee74bec9b1a95ad92c8b40e'
def record(path,v):
 return dict(url=path.name,bytes=path.stat().st_size,sha256=sha(path.read_bytes()).hex(),**{'from':v})
def make(row):
 v=row['from'];blob=(repo/row['url']).read_bytes()
 assert sha(blob).hex()==row['sha256']
 h,ops=parse(blob)
 assert h[52:]==nh[20:52] and h[12:20]==nh[4:12]
 loc=[a for a,n,t in ops]
 result=out/f'luatok-{v}-2024702488.luapatch'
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
verified={"2024702421": "374b760dc688f27fc8001fe209929d3e32e44bea41252d127215804d15ad564d", "2024702422": "d3264e4afb278c7f87570889c7ac81ab1d24b3884dacec2603d196a6d131995f", "2024702424": "61bbf1bc8130c7c888ecc93e2625958cd8ec1eb13e022922d6edec939086b49c", "2024702425": "53999f3eb062adecad4e080822a49518cf3640de978a936663e2a23c880f9363", "2024702426": "5be9fe9e2bc8e24ea7056dc6cbc45fd2593b18e915e87830b7196b646f2441d6", "2024702427": "c34be7df58905274b016e6536f96eae035b552cee41771592369e125e27f2c3e", "2024702428": "bbf05c1abf67e0ca89230054521e8dfcc31a4733442595e343cb0f83b3263078", "2024702429": "cd0205eae7ffa0a19cc12188c1638570fb5717c8bdf4d9e082fe9a0e8082f1e1", "2024702430": "f236ed6dab5d9f412ae04ad3bb9cbdb67adac8737cb0a3485486b70a58e76cc9", "2024702431": "87f1488c2437bc6e5bd2157cf197f2a7749dcd4e39217162c7ee57e0e6a8a597", "2024702432": "a3983bfa7a5095cb1a044c03becfdb4a212913e17f1fb955330cfe45f48af70a", "2024702433": "03909f754ac0982001711c9b20e1207b9a068d11823232a1f0d711da06c624d6", "2024702434": "d3cf5f9556b42c9c0bc5cfae2164b6f3ac41959b752c552c2d70203e3fadf65a", "2024702435": "25236c13930c387ceb1c604c9ddccae3f999a73332a1ad122ec75aabc906eb5b", "2024702436": "26051f22cd769f8ac815e04b07e3bdd44a0771fded79eb9204e374982935dfbb", "2024702437": "3c87a151b4cbf6496b9e31991839891e2c224a7e90b446b284876236173f19d6", "2024702438": "f19dc14368fedd54469f5901e7fe9e04123382f51169d8d53ef155128d0c0d0a", "2024702439": "ab14cac04c698a11f10fc7fcd6f75b2e5e8927c9ee3b50ccdc890966adbd7fba", "2024702441": "0a77aeded71dc7ad723d8d21aa31fef37357b003a5792114fe9ee50c35459bac", "2024702442": "ccf591dab177d8e35276ac85dbfb2c2dae4c4d76bb9d42a8ed7f6103008d3ca0", "2024702443": "e988f34b03b3b17724f205b5ad583ccc9c61a8e3d0370367825b9b96b85148c1", "2024702444": "baabd29608e7cf11e4c06157b0a9d7f23c1a4fa8656569443b8f76ab92b8c15e", "2024702445": "cbc94e4162e719dd13c0c9fb9086484fe99273d9c264ef156b20f12d2d90c3a1", "2024702446": "7fcfb0522b8c023d2c6d8835748f32d6b6750280acd49728cc9176034c2a7b34", "2024702447": "10503aebbc0b47263854903c96a212cd27e154867c69cfea5a8224a40e26b016", "2024702448": "c490745e5e532ae2b0671612ea1bc6cea5a66c2d546686437fd66159c83e8c7d", "2024702449": "4f111b11ab085df2fe38b20216cc18f898cf3afc8005618c755f5ece16eef204", "2024702450": "59cfd36919e5520eea3d41d84c9c62e1b93fd541b9928b0b796cd20498c51f05", "2024702451": "6bb8cb39307c068216712b468dbad6b61dac471f41f9ee44fc12434d43d26ef2", "2024702452": "f597e207e42bc01eec5f757bb257cbcbe32bdcef6b9f61690ddd7b3fae0f2289", "2024702453": "2eee75e15fa79240b5fef8e69a8f0bc645e3bb796169abd989708c948fe4cc0c", "2024702454": "3e91086bdcf4b9e23b16c46a3e8a842fabcf57072a26f6ace8b344370f4a7b6a", "2024702455": "4c9ef2e882aff3386ba31608107c6fbb22ad2f70ad04444c4154e760bddd0aff", "2024702456": "08bfae640c031f136e91ac33dafe67e6c831c25cbb4643e6337248fdcd0c8eb1", "2024702457": "d3715aaf7d383d16776a29ffec0c8a3226400939c85a2ad346dd52c01283fd24", "2024702458": "86bf7914ed87253c299687c7bf42623af4aa80193bd0d9ee245dc70d5da9a555", "2024702459": "13d6f77a80342fcb0ab5728434c8088e321caea2477eb03e37ea884dc759f861", "2024702460": "2d30848d7b785ff3985981b8996c014ac43372d3457eb8101923ada4e0907f68", "2024702461": "9a435f67496ed09191ff39fd6ff2b1a12ee23c4852a3bda27a36fa8d72f72150", "2024702462": "865c679d8a9ab8fc1175480f92857f579d18c0d2008261e807520846f4ce0d2c", "2024702463": "53056755a8173dc775c43a7555d11cd1848e1bd557cf3a2cf276f9125d8a2156", "2024702464": "583482608029d1877e189c8461951874d1cb2006084259e7d09d05e082fb46b0", "2024702465": "d34a01106d92edb9c0794a0254dc4c78b040bab33df26bf843909521ebbf4281", "2024702466": "9087640c2be3d77b3396c3604ae3fde119352ce5d11380c66385d469a441b08b", "2024702467": "872a6d92f3b428ebae6c4b5a754914dea59310582959ae5f6c77c2d3ad3bbc0a", "2024702468": "0a42aa23b988bcf0d55af8c8f084b1a684d02794a43431cade905c16a70c1532", "2024702469": "f2c608bb255ce2b73f4251a3f16af37971523d24e6fc3cf0552a1d9a4ac1d546", "2024702470": "0dd97d2aa8be02c78e5b7baafe4e11c297ad44c42f707dadf35837b7e057272a", "2024702471": "288b07990c3cb46453deaa5f90499ddaf4575a57356f7561f2a775e5123a24eb", "2024702472": "1c9935d3a2c219cf0fee819ad910deb0f2878572ab42025e2c0994354333ec20", "2024702473": "3ffb8d90ce4b3827aef1b50f2c66bdeec16f15f569f03da0485cff076b385461", "2024702474": "8f41325c25dc82efa41e7ee77d280675a35bdb85248a6292d965ef7fbf19a549", "2024702475": "ee351223602efd900da9458345c7db433bf1330b5133a2633c88a705dab201e1", "2024702476": "e3a77cdacdd852c5f869ea6fb375b2338d5cc19ccb303e7554f34675081aacb7", "2024702477": "dc7524acb4ff07e2663d21f9d25711be845dde15989cdd6815f2669f81a37db8", "2024702478": "d7c8647393bf50a838d3ff8bdd1f8884a1d84fe803d9628d7af7585d884702ab", "2024702479": "958f4228f04d15de3befe6db09fc37a3ed6e8801c1caea0d88df2fa507e3d689", "2024702480": "f376c4d381e8e6f610dd80a67ef7c3c44ea47bb0ee90fcac894e8b016783db97", "2024702481": "5861f50752a5bacfd477703476388480ae051fc4266bcdd39792837d0d3f0cce", "2024702482": "31eb813bee0d0d5ad5718d57c118ef1d14857f044280c4b8ab59a5a998a917aa", "2024702483": "8fcbbcaab5c9a7e438dcce86ead8b2cb280b7f67765985c6437d1890c36f38b4", "2024702484": "055817d0237b8c43876fae25eb86046f75c766ee41f4c61ec9d17d15f269a3de", "2024702485": "99ac33cacbdb5cbc35d64d2f9bb535e7d679e518dbe2213834fe7d304d179551", "2024702486": "073a86ca8ce860569616d07ba53849acf0ee3f3a75437c560a41e57f7dbc51ec", "2024702487": "f08b585d6d801d0264b8d49c6109e89eb2df039f443631218c7408c92a37870d"}
with concurrent.futures.ThreadPoolExecutor(3) as pool:
 rows=[record(new,2024702487)]+list(pool.map(make,old['patches']))
assert len(rows)==len(set(r['from'] for r in rows))==65
(out/'feed.json').write_text(json.dumps(dict(version_code=2024702488,patches=rows),indent=2)+'\n')
print('verified',len(rows))


import subprocess
def git(*args):
 subprocess.run(['git',*args],check=True)
git('config','user.name','LuaTok Release')
git('config','user.email','luatok-release@users.noreply.github.com')
for i in range(0,65,17):
 paths=[row['url'] for row in rows[i:i+17]]
 if i==51:paths.append('feed.json')
 git('add','--',*paths)
 git('commit','-m','Publish LuaTok year recap 2024702488 (%s/4)'%(i//17+1))
 git('push','origin','HEAD:refs/heads/luatok-ready-2488')

