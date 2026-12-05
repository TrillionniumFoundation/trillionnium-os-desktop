#!/usr/bin/env python3
"""New SDK37 signing support, derived from the exact historical SDK helper.

This is not recovery of the lost r3/r4 helper. The 81-file tool roster, ZIP,
DEX and ELF validation remain from the original source. No app acquisition,
selection, installation, private key creation, or direct entry point exists.
"""
import argparse,ctypes,datetime,hashlib,json,math,os,pathlib,re,select,signal,stat,struct,subprocess,sys,time,zipfile,zlib

TOOL_EXPECTED={'origin': 'EXISTING-KEY-RESULT.public_held_inputs', 'files': [{'relative': 'android-37.0/zipalign', 'bytes': 256480, 'sha256': '0859ed6e59d3ded7519cd6e6409c0d9ce914af0e09dadc2dce7965ee2e991852'}, {'relative': 'android-37.0/aapt2', 'bytes': 6274200, 'sha256': '0f1c0e560f99db510a76ebc99ad5c3e68438f62e8e8617018a716ca4a589a699'}, {'relative': 'android-37.0/lib/d8.jar', 'bytes': 20528803, 'sha256': 'a26ee56252adcff6752c379ae255a0ad538ebec60189e078ec6855487107637d'}, {'relative': 'android-37.0/lib/apksigner.jar', 'bytes': 1181416, 'sha256': '2defad215d7ff52968a409cde528cdaef7918b115e276b8e3378ca7a178e4180'}, {'relative': 'android-37.0/lib64/libc++.so', 'bytes': 1545448, 'sha256': '9d4c9036e8eca07cb7cf161128c362e8e5550ede7cd7f99078d559c14a5fdf9a'}, {'relative': 'jdk-21.0.2/release', 'bytes': 1223, 'sha256': 'f99c9bbe8dc946d63909e319ba2d9dcd8cf7a3078721d1f7ab177bb275a740bb'}, {'relative': 'jdk-21.0.2/conf/logging.properties', 'bytes': 2732, 'sha256': 'b62d2733ab99556b108a1951d894c5a8d76b1ac7a00c02c388f9eb9be046c56f'}, {'relative': 'jdk-21.0.2/conf/jaxp.properties', 'bytes': 7302, 'sha256': '7d95c49465d0c836d608d02856d3b097934dfb5dc4bd2279affaf337d045b708'}, {'relative': 'jdk-21.0.2/conf/sound.properties', 'bytes': 1210, 'sha256': '299c2360b6155eb28990ec49cd21753f97e43442fe8fab03e04f3e213df43a66'}, {'relative': 'jdk-21.0.2/conf/net.properties', 'bytes': 6608, 'sha256': 'a88eeb56c61c0df79c8d000a43de10dba48c77130c8ada1af942c9a8ce29a787'}, {'relative': 'jdk-21.0.2/conf/sdp/sdp.conf.template', 'bytes': 1455, 'sha256': 'e9441e51f0d29e25313d33a9005640f11ad93c27f01bc46a34bf02f2a98ffd6b'}, {'relative': 'jdk-21.0.2/conf/management/management.properties', 'bytes': 14988, 'sha256': '07dffdd85b01c19bf46ca320a699aba48dd6b01043eb0bd6a9528c7993312bad'}, {'relative': 'jdk-21.0.2/conf/management/jmxremote.password.template', 'bytes': 5690, 'sha256': '0273b6a6b9e20e6ce54c5aee70164028e0395063b2b7d39060a40b6495543dbf'}, {'relative': 'jdk-21.0.2/conf/management/jmxremote.access', 'bytes': 3997, 'sha256': '0c25d26ee212ca1e8c33f67c3c460d43fe849c3a1d23dbe341148517602b280c'}, {'relative': 'jdk-21.0.2/conf/security/java.security', 'bytes': 64249, 'sha256': '78f06ea1ce6fe10c188c99f6e4ca5631060e6e1b193ae598c0dfc6f3c3b6ac75'}, {'relative': 'jdk-21.0.2/conf/security/java.policy', 'bytes': 2294, 'sha256': 'd51bcab7ed301caeff3779a5e777e6019864cecee5e2abc102ef991b0de77af2'}, {'relative': 'jdk-21.0.2/conf/security/policy/README.txt', 'bytes': 2390, 'sha256': '6da0747334b0fea7592fd92614b2bbc8b126535e129b1fee483774d914e98eb5'}, {'relative': 'jdk-21.0.2/conf/security/policy/limited/default_local.policy', 'bytes': 647, 'sha256': '2b2627548e61316150d47ffc3e6cad465ca05b3cccd4785eb7d21aa7baa0f441'}, {'relative': 'jdk-21.0.2/conf/security/policy/limited/exempt_local.policy', 'bytes': 566, 'sha256': '8c3d7648abcd95a272ce12db870082937f4d7f6878d730d83cb7fbb31eb8b2c9'}, {'relative': 'jdk-21.0.2/conf/security/policy/limited/default_US_export.policy', 'bytes': 146, 'sha256': '758b930a526fc670ab7537f8c26321527050a31f5f42149a2dda623c56a0a1a9'}, {'relative': 'jdk-21.0.2/conf/security/policy/unlimited/default_local.policy', 'bytes': 193, 'sha256': '8d8a318e6d90dfd7e26612d2b6385aa704f686ca6134c551f8928418d92b851a'}, {'relative': 'jdk-21.0.2/conf/security/policy/unlimited/default_US_export.policy', 'bytes': 146, 'sha256': '758b930a526fc670ab7537f8c26321527050a31f5f42149a2dda623c56a0a1a9'}, {'relative': 'jdk-21.0.2/lib/libjsvml.so', 'bytes': 866496, 'sha256': 'a0675b36502f4dd433ca36ce4cef2af1c720fdda0b75f21c042d39cf583186c9'}, {'relative': 'jdk-21.0.2/lib/jspawnhelper', 'bytes': 17792, 'sha256': 'b8ce90d2703e7e34c5f6dfc148151f99c6a0749c3eac72a5093c9b7b7ebf65db'}, {'relative': 'jdk-21.0.2/lib/libj2pkcs11.so', 'bytes': 92448, 'sha256': 'f05299c129207d0e3c8923f7ec69a8eb0461f8b714fa10bcaa5fa9f632a7c045'}, {'relative': 'jdk-21.0.2/lib/libverify.so', 'bytes': 64016, 'sha256': '55453d9c9f03fb3853a7691849b0a7056e3d6349135cb25444da3b151c6a1afa'}, {'relative': 'jdk-21.0.2/lib/libmanagement_agent.so', 'bytes': 7752, 'sha256': '87f6e552579d656d7709e198bffad4ca691fde4bf1722d7df4352e4f6d0e88f6'}, {'relative': 'jdk-21.0.2/lib/libj2gss.so', 'bytes': 47056, 'sha256': 'db711a9a2d4107aa37a4f546fbdc2322957d82a8eaf6a10c0b8ca477174cf739'}, {'relative': 'jdk-21.0.2/lib/libfontmanager.so', 'bytes': 2737336, 'sha256': 'adfaf5aae339010f40cd1311527373e327698b305af152650920adb2b442ccc5'}, {'relative': 'jdk-21.0.2/lib/jvm.cfg', 'bytes': 29, 'sha256': 'aa9efb969444c1484e29adecab55a122458090616e766b2f1230ef05bc3867e0'}, {'relative': 'jdk-21.0.2/lib/psfont.properties.ja', 'bytes': 3793, 'sha256': '5a4bd51b969bf187ff86d94f4a71fdfbfa602762975fa3c73d264b4575f7c78f'}, {'relative': 'jdk-21.0.2/lib/liblcms.so', 'bytes': 588888, 'sha256': '9c6c14823c19d07764f37294e06cd834300a9f3fc742965a37d70c2d64a10f07'}, {'relative': 'jdk-21.0.2/lib/libmlib_image.so', 'bytes': 607208, 'sha256': 'dafd204a38d899c6eee00e91cae6dca81d7c8d0914f314e33a1d6777958c5f61'}, {'relative': 'jdk-21.0.2/lib/libawt_headless.so', 'bytes': 38488, 'sha256': 'd32f66b1d5d4cc138ead77b148dcd30f9085ede4deb3802f6e724f35a21c1b2e'}, {'relative': 'jdk-21.0.2/lib/libjaas.so', 'bytes': 7744, 'sha256': 'b79ac9293e6421b6a0a6b9e5af3a465183e7e23dfdbb1a5990ad491ca820ef3a'}, {'relative': 'jdk-21.0.2/lib/libzip.so', 'bytes': 41056, 'sha256': '1a34363d63b83ae28fe546923aa73b637dbf455911b40ac9e5a62c3a6b89c3dd'}, {'relative': 'jdk-21.0.2/lib/libjava.so', 'bytes': 173960, 'sha256': 'febbdf980d8c1857ee85ec62477777f5861f81a5746868af2838f4c10438c3b9'}, {'relative': 'jdk-21.0.2/lib/libjsound.so', 'bytes': 80336, 'sha256': '2a5cff8de8e6bfe91e5dc558891d95f1847983848d963733af310d032e8f6f65'}, {'relative': 'jdk-21.0.2/lib/modules', 'bytes': 139257677, 'sha256': '9d7505f88da56f28139935bdbd4dc4205dcc21145d8a6ff393ad509dd42c5b6d'}, {'relative': 'jdk-21.0.2/lib/libjawt.so', 'bytes': 7736, 'sha256': 'fb09ef4108841ab55f5db3c995c3905bb4e3e0b6d83765379b845cc89394e9d5'}, {'relative': 'jdk-21.0.2/lib/classlist', 'bytes': 78842, 'sha256': 'aa0a2a44d5e2fb8b9cacf4bc7e40119d8bc8d0a41046f14a375118f04a959a3a'}, {'relative': 'jdk-21.0.2/lib/libawt_xawt.so', 'bytes': 575400, 'sha256': '708ec99da0a7e605928963bd4df45d0bbc12d05ce912cc021186255bc09b5f78'}, {'relative': 'jdk-21.0.2/lib/libawt.so', 'bytes': 809536, 'sha256': '26b8ae25f7735f4a1ba531a967acc02a8b95d0a63bcbacda2790be9fecc6bc5b'}, {'relative': 'jdk-21.0.2/lib/libmanagement.so', 'bytes': 25432, 'sha256': '716898e4f4dc62e6a3d2ab1f8336c57307ab03e98999c1fa99653c7a955aa2e1'}, {'relative': 'jdk-21.0.2/lib/lible.so', 'bytes': 127776, 'sha256': '3ce32ba98c73deddb50606d5895cc2088e49ac094f24af5fbd511379dbc52ef2'}, {'relative': 'jdk-21.0.2/lib/libsplashscreen.so', 'bytes': 368536, 'sha256': '57b9f5d5b26456214536b660103da126f953469a776f1dff844f47f998bb5c5c'}, {'relative': 'jdk-21.0.2/lib/libjimage.so', 'bytes': 145544, 'sha256': '781dd7893fac35edba71472c18d52235673d9931362b17c84af433c6158eba34'}, {'relative': 'jdk-21.0.2/lib/libjavajpeg.so', 'bytes': 239976, 'sha256': '18937c7fa11ffdcca3b3c70da6808bd059551d76386415bb8d499f6b2e3e62f8'}, {'relative': 'jdk-21.0.2/lib/libprefs.so', 'bytes': 11976, 'sha256': 'd67392f3d7ebf56f557979c553a715c2b52f82b4c9b5753b9d6517881809717f'}, {'relative': 'jdk-21.0.2/lib/libjdwp.so', 'bytes': 297856, 'sha256': '4fbf15181e9bb538627ad97fbca3172a7a3c58786ad499894b9be9ccf67e21e0'}, {'relative': 'jdk-21.0.2/lib/tzdb.dat', 'bytes': 103785, 'sha256': 'b7dba25abdfee317daa042c89b01e5711f5781d020dd733ba411760b72addb93'}, {'relative': 'jdk-21.0.2/lib/libnio.so', 'bytes': 104696, 'sha256': '2a023f67a37566d938dc0a0e2c285f1f3f9b7321ca0ff706d5da731df4bdb536'}, {'relative': 'jdk-21.0.2/lib/libsctp.so', 'bytes': 27944, 'sha256': '85a8edfce19e52b683d96c4e4f8f01384b8bb4c7c205173d2eed679b9cafda7c'}, {'relative': 'jdk-21.0.2/lib/jexec', 'bytes': 12480, 'sha256': '9a0d7237492d2487dbf215762c1622e7475f4fce6dbde6a8b8780fe43157a71c'}, {'relative': 'jdk-21.0.2/lib/librmi.so', 'bytes': 7480, 'sha256': 'c4edfc94c95f3d6c074209c9dd5c07e0dcbd7a9ad5234e16d85ba04101604eff'}, {'relative': 'jdk-21.0.2/lib/libsaproc.so', 'bytes': 180104, 'sha256': 'd27f9094c7a90d3e0d42c8a8de0e9f8d73e1786e38c63efc35b9cd33557998d6'}, {'relative': 'jdk-21.0.2/lib/libnet.so', 'bytes': 61352, 'sha256': '91350e47e9235a221805c522b56be45412bd0874b07c3b98c3cfe15a75705aa7'}, {'relative': 'jdk-21.0.2/lib/libsyslookup.so', 'bytes': 7464, 'sha256': '8602234763b0a09ec87a954d5a88452714b5237e870d384881c742d9166335d0'}, {'relative': 'jdk-21.0.2/lib/psfontj2d.properties', 'bytes': 11390, 'sha256': '780c565d5af3ee6f68b887b75c041cdf46a0592f67012f12eeb691283e92630a'}, {'relative': 'jdk-21.0.2/lib/libextnet.so', 'bytes': 12976, 'sha256': 'dd571df13e7557cb1fbb2e8522cf3b0af8010dbd2eee58a1b58eea56eb38f725'}, {'relative': 'jdk-21.0.2/lib/libj2pcsc.so', 'bytes': 17480, 'sha256': '7b8935cda6d3a99f8b4b27624162e01a9c0977fa4f38ec9a7423c66345099841'}, {'relative': 'jdk-21.0.2/lib/libdt_socket.so', 'bytes': 27608, 'sha256': 'd317ff9be6b2af2982f2186bcc8e9b084f7c64a5d46897efebc821647127375b'}, {'relative': 'jdk-21.0.2/lib/ct.sym', 'bytes': 10715134, 'sha256': '951fce04b824e0e44c8391cc816657b69f33c6b2b69d5d57e9201e2eaf9e2ebf'}, {'relative': 'jdk-21.0.2/lib/libmanagement_ext.so', 'bytes': 32992, 'sha256': '83ad9c36591dca6296ee4990f30bdbe0dae90c2fcaf153c735e81af8648ba246'}, {'relative': 'jdk-21.0.2/lib/libjsig.so', 'bytes': 12672, 'sha256': '3d75da645d19b32e764ef9f584f4d9af7110654e27c24bcddb55dcb2f19e2fdb'}, {'relative': 'jdk-21.0.2/lib/jrt-fs.jar', 'bytes': 110108, 'sha256': '487c5a8ff1bcc6d27a2211fea000a3650804ca9e70ced54c086c0114fdd165dc'}, {'relative': 'jdk-21.0.2/lib/libinstrument.so', 'bytes': 54592, 'sha256': 'c9d90f29e0de4c5a90ca70625e601292c77418f81f7cd432ce45a2842d6ec320'}, {'relative': 'jdk-21.0.2/lib/libjli.so', 'bytes': 73032, 'sha256': '2284e8c5dba0319f9d32358ae9e58ab6650632fa8b179f8846264277210526d3'}, {'relative': 'jdk-21.0.2/lib/libattach.so', 'bytes': 12808, 'sha256': '706d7a8c0877ca04efe083f42f4dda0981d8c26b95f87e94256ce8fa009a4132'}, {'relative': 'jdk-21.0.2/lib/security/cacerts', 'bytes': 129829, 'sha256': 'c6819032466582696bbfeec2beab4859cb2fb67b93f2b37ea007170c79f6d9ac'}, {'relative': 'jdk-21.0.2/lib/security/public_suffix_list.dat', 'bytes': 229405, 'sha256': '00ca9e095528e79cdcffcf6fec30c4c8c1fe45edf168e715cc89ab39b5c487b4'}, {'relative': 'jdk-21.0.2/lib/security/blocked.certs', 'bytes': 2488, 'sha256': '96572f243f31c2ef81a6e627542e596f6a9295cff3c7ae095c1b595cb1457ded'}, {'relative': 'jdk-21.0.2/lib/security/default.policy', 'bytes': 10657, 'sha256': '2bd418aab30b091b136962f80be7ddf39dcba85f082a558a6993848ae65366ae'}, {'relative': 'jdk-21.0.2/lib/jfr/profile.jfc', 'bytes': 37353, 'sha256': '6fc5bd1ac1cde8aacd004f0a0be6a43de314e096dfc880a4582836f6fa91e64c'}, {'relative': 'jdk-21.0.2/lib/jfr/default.jfc', 'bytes': 37398, 'sha256': 'b2dd1f82a8ea78b3da43573b1bd146cf068088f573bb5824e306b4fa2d3d968c'}, {'relative': 'jdk-21.0.2/lib/server/classes.jsa', 'bytes': 14602240, 'sha256': 'c9d921b3db1d119e0c8b77d73120e860beb12888a6b7872e4a70abbfcfeb8028'}, {'relative': 'jdk-21.0.2/lib/server/libjvm.so', 'bytes': 25397168, 'sha256': '469622a2ac334812bed71790e7e8ba9c66e7d04ecee5dc628b4c4df77315bf9f'}, {'relative': 'jdk-21.0.2/lib/server/classes_nocoops.jsa', 'bytes': 15024128, 'sha256': '94fa25077135288ebd497ded9179684129ad22dee1d1fde4c15c10dd9578a760'}, {'relative': 'jdk-21.0.2/lib/server/libjsig.so', 'bytes': 12672, 'sha256': '3d75da645d19b32e764ef9f584f4d9af7110654e27c24bcddb55dcb2f19e2fdb'}, {'relative': 'jdk-21.0.2/bin/javac', 'bytes': 12416, 'sha256': '11b7944c5ca2a06b03c24452bb2841f0cec2abc891cd0379ddf57bc1edad89d5'}, {'relative': 'jdk-21.0.2/bin/java', 'bytes': 12328, 'sha256': '5dda16a9b19944151e5bfc0684f438a6a1a3d2a2e28d19cb5bc0422daeaf185d'}]}
P=pathlib.Path
CURRENT=None

def require(ok,message):
 if not ok:raise RuntimeError(message)

def f9(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]

def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()

class Held:
 def __init__(self,path,expected=None,limit=2*1024**3):
  self.path=P(path);require(self.path.is_absolute() and self.path.resolve(strict=True)==self.path,'held input path alias')
  self.fd=os.open(self.path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC);self.closed=False
  try:
   self.stamp=f9(os.fstat(self.fd));require(stat.S_ISREG(self.stamp[2]) and self.stamp[5]==1 and self.stamp[6]<=limit,'held input must be bounded single-link regular file')
   require(tuple(self.stamp[3:5]) in {(0,0),(os.getuid(),os.getgid())} and not self.stamp[2]&0o022,'held input must be root/caller owned and not group/world writable')
   actual=self.hashes();self.pin={'path':str(self.path),'f9':self.stamp,**actual}
   if expected:
    for key in ('bytes','sha256','md5'):
     if key in expected:require(actual[key]==expected[key],'held input '+key+' differs '+str(self.path))
   if expected and 'f9' in expected:require(self.stamp==expected['f9'],'held input full F9 differs '+str(self.path))
  except BaseException:
   self.close();raise
 def hashes(self):
  sha=hashlib.sha256();md5=hashlib.md5();off=0
  while True:
   if CURRENT:CURRENT.guard()
   data=os.pread(self.fd,1024**2,off)
   if not data:break
   off+=len(data);sha.update(data);md5.update(data)
  require(off==self.stamp[6] and self.stamp==f9(os.fstat(self.fd))==f9(self.path.lstat()),'held input changed during full hashing '+str(self.path))
  return {'bytes':off,'sha256':sha.hexdigest(),'md5':md5.hexdigest()}
 def bookends(self):
  actual=self.hashes();require(all(actual[k]==self.pin[k] for k in ('bytes','sha256','md5')),'held input full-body bookends differ '+str(self.path));return True
 def fdpath(self):return '/proc/self/fd/'+str(self.fd)
 def close(self):
  if not self.closed:os.close(self.fd);self.closed=True

def enable_subreaper():
 require(signal.getsignal(signal.SIGCHLD)==signal.SIG_DFL,'verifier must retain its own unreaped children')
 libc=ctypes.CDLL(None,use_errno=True)
 require(libc.prctl(36,1,0,0,0)==0,'cannot become this verifier process subtree subreaper')
 value=ctypes.c_int();require(libc.prctl(37,ctypes.byref(value),0,0,0)==0 and value.value==1,'subreaper setting not retained')

def direct_children(pid):
 result=set()
 try:tasks=list(P('/proc',str(pid),'task').iterdir())
 except (FileNotFoundError,ProcessLookupError):return result
 require(len(tasks)<=4096,'owned process thread bound exceeded')
 for task in tasks:
  try:result.update(int(x) for x in (task/'children').read_text(encoding='utf-8',errors='surrogateescape').split())
  except (FileNotFoundError,ProcessLookupError):continue
 # Some process surfaces expose an empty task/children file. Cross-check the
 # actual PPID field; never treat that empty convenience file as retirement.
 for proc in P('/proc').iterdir():
  if not proc.name.isdigit():continue
  try:
   raw=(proc/'stat').read_text(encoding='utf-8',errors='surrogateescape');tail=raw[raw.rfind(')')+2:].split()
   if int(tail[1])==pid:result.add(int(proc.name))
  except (FileNotFoundError,ProcessLookupError):continue
 return result

def proc_identity(pid):
 proc=P('/proc',str(pid));raw=(proc/'stat').read_text(encoding='utf-8',errors='surrogateescape');tail=raw[raw.rfind(')')+2:].split()
 return {'pid':pid,'ppid':int(tail[1]),'pgid':int(tail[2]),'session':int(tail[3]),'start_ticks':int(tail[19]),'uid':proc.stat().st_uid,'cgroup':(proc/'cgroup').read_text(encoding='utf-8',errors='surrogateescape').strip(),'state':tail[0]}

def failure_record(error):
    """Comparison-only snapshot; diagnostic failure never bypasses cleanup."""
    try:
        name = type(error).__name__
        message = str(error)[:4096].encode('utf-8', 'backslashreplace').decode('utf-8')
    except BaseException:
        name, message = 'UnprintableFailure', 'original failure text unavailable'
    row = {'type': name, 'message': message}
    if name not in ('CpuCapacityUnavailable', 'CpuCensusUnavailable'):
        return row
    row['resource_observation_comparison_only'] = True
    row['resource_observation_census_accepted'] = False
    try:
        original = error.observation
        if type(original) is not dict:
            raise TypeError('original CPU observation is not a dictionary')
        # Keep the actual identity even if the complete diagnostic is oversized
        # or contains a value that the JSON encoder refuses. These values are
        # never treated as a fresh PID/cgroup binding or a resource permission.
        identity = {}
        for key in ('pid', 'start_ticks'):
            value = original.get(key)
            if type(value) is int and value > 0:
                identity[key] = value
        for key, limit in (('cgroup', 8192), ('comm', 256), ('covers_reason', 256), ('kind', 256)):
            value = original.get(key)
            if type(value) is str and len(value) <= limit:
                identity[key] = value
        if identity:
            row['resource_identity_json_ascii'] = json.dumps(
                identity, sort_keys=True, ensure_ascii=True, allow_nan=False,
                separators=(',', ':'))
        # ASCII JSON stays ASCII when Runner.save later uses ensure_ascii=False.
        # Storing the encoded string preserves surrogateescape values without
        # handing an unpaired surrogate to UTF-8 encoding during final cleanup.
        encoded = json.dumps(original, sort_keys=True, ensure_ascii=True,
                             allow_nan=False, separators=(',', ':')).encode('ascii')
        row['resource_observation_bytes'] = len(encoded)
        row['resource_observation_sha256'] = hashlib.sha256(encoded).hexdigest()
        if len(encoded) > 256 * 1024:
            row['resource_observation_body_omitted'] = 'original comparison exceeds 262144-byte diagnostic bound'
        else:
            row['resource_observation_json_ascii'] = encoded.decode('ascii')
    except BaseException as diagnostic_error:
        # Do not serialize the exception's __dict__, traceback, arbitrary repr,
        # current owner object, environment, command line or private material.
        row['resource_observation_capture_error'] = type(diagnostic_error).__name__
    return row


def owned_command(argv,stdout,stderr,cwd,env,passfds,deadline,executable_fd,pidfd_factory=os.pidfd_open,exec_gate=None):
 """Keep the owned leader unreaped until its complete observed subtree retires.

 All tools are serial. Subreaper adoption lets us find even a child which creates
 a new process group/session. The preexisting direct-child roster is excluded.
 A failed pidfd_open cannot justify abandoning an already spawned owned child.
 """
 require(type(executable_fd)is int and executable_fd in passfds,'original executable FD was not retained')
 require(stat.S_ISREG(os.fstat(executable_fd).st_mode),'original executable FD is not regular')
 require(time.monotonic()<deadline,'original verifier deadline ended before birth')
 if CURRENT:CURRENT.guard()
 if exec_gate is not None:
  require(type(exec_gate)is tuple and len(exec_gate)==2 and all(type(v)is int for v in exec_gate)
   and exec_gate[0]in passfds and exec_gate[1]not in passfds,'original Python exec gate differs')
 baseline=direct_children(os.getpid());require(not baseline,'serial signing owner already has a child')
 child=None;leader_fd=None;identity=None;rc=None;error=None;signals=[];cleanup_errors=[];tracked={};leader_reaped=False;cleanup_end=None
 original_group=None;own_cgroup=P('/proc/self/cgroup').read_text(encoding='utf-8',errors='surrogateescape').strip()
 def capture():
  roots=({child.pid} if child is not None else set())|set(tracked)|(direct_children(os.getpid())-baseline)
  seen=set();todo=list(roots)
  while todo:
   number=todo.pop()
   if number in seen or number in baseline:continue
   seen.add(number);require(len(seen)<=512,'owned verifier descendant bound exceeded')
   if child is not None and number==child.pid:
    todo.extend(direct_children(number));continue
   try:
    row=proc_identity(number);require(row['uid']==os.getuid() and row['cgroup']==own_cgroup,'original verifier descendant ownership differs')
    require(identity is None or row['start_ticks']>=identity['start_ticks'],'unexpected older child in original verifier subtree')
    if number not in tracked:
     fd=os.pidfd_open(number)
     try:
      again=proc_identity(number);require(all(row[k]==again[k] for k in ('pid','start_ticks','uid','cgroup')),'original verifier descendant changed while opening PIDFD')
      tracked[number]=(fd,row);fd=None
     finally:
      if fd is not None:os.close(fd)
    else:require(tracked[number][1]['start_ticks']==row['start_ticks'],'tracked verifier descendant PID reused')
    todo.extend(direct_children(number))
   except (FileNotFoundError,ProcessLookupError):continue
 def terminal(fd):
  poll=select.poll();poll.register(fd,select.POLLIN);return bool(poll.poll(0))
 def reap_descendants():
  for number,(fd,row) in tracked.items():
   if not terminal(fd):continue
   try:
    observed=os.waitid(os.P_PIDFD,fd,os.WEXITED|os.WNOHANG|os.WNOWAIT)
    if observed is not None:
     require(observed.si_pid==number,'adopted original descendant wait identity differs')
     os.waitid(os.P_PIDFD,fd,os.WEXITED|os.WNOHANG)
   except ChildProcessError:pass # Already reaped by its original parent.
 def all_descendants_retired():
  return all(terminal(fd) and 'Pid:\t-1\n' in P('/proc/self/fdinfo/'+str(fd)).read_text(encoding='utf-8',errors='surrogateescape') for fd,row in tracked.values())
 try:
  require(time.monotonic()<deadline,'original verifier deadline ended after its pre-birth guards')
  child=subprocess.Popen(argv,executable='/proc/self/fd/'+str(executable_fd),stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,cwd=cwd,env=env,pass_fds=passfds,start_new_session=True)
  # Do not poll()/wait() here: until cleanup ends, our unreaped child anchors
  # its PID/PGID even if PIDFD creation itself fails.
  identity=proc_identity(child.pid);original_group=identity['pgid']
  require(identity['uid']==os.getuid() and identity['cgroup']==own_cgroup and identity['pgid']==identity['session']==child.pid,'original verifier leader identity differs')
  leader_fd=pidfd_factory(child.pid)
  again=proc_identity(child.pid)
  require(all(again[k]==identity[k]for k in ('pid','ppid','pgid','session','start_ticks','uid','cgroup')),'original signing leader changed during PIDFD capture')
  if exec_gate is not None:
   if CURRENT:CURRENT.guard()
   require(time.monotonic()<deadline and not terminal(leader_fd),'original child retired before exec release')
   require(os.write(exec_gate[1],b'G')==1,'original Python exec gate short write')
  while True:
   require(time.monotonic()<deadline,'original verifier child deadline expired')
   if CURRENT:CURRENT.guard()
   capture();reap_descendants()
   observed=os.waitid(os.P_PIDFD,leader_fd,os.WEXITED|os.WNOHANG|os.WNOWAIT)
   if observed is not None:
    require(observed.si_pid==child.pid,'original verifier wait identity differs')
    capture();reap_descendants()
    require(all_descendants_retired() and not(direct_children(os.getpid())-baseline-{child.pid}),'original verifier leader exited with live descendants')
    if CURRENT:CURRENT.guard()
    require(time.monotonic()<deadline,'original verifier terminal acceptance exceeded its deadline')
    break
   require(time.monotonic()<deadline,'original verifier child deadline expired')
   require(os.fstat(stdout.fileno()).st_size<=16*1024**2 and os.fstat(stderr.fileno()).st_size<=16*1024**2,'normal verifier log limit exceeded')
   time.sleep(min(.05,max(0,deadline-time.monotonic())))
 except BaseException as exc:
  error=failure_record(exc)
  if child is not None:
   try:
    # A waitid(...WNOWAIT) observation also pins a failed-pidfd leader as our
    # still-unreaped child. No process-group signal occurs after it is reaped.
    before=os.waitid(os.P_PID,child.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
    require(before is None or before.si_pid==child.pid,'original unreaped leader unavailable')
    if identity is None:identity=proc_identity(child.pid);original_group=identity['pgid']
    require(original_group==identity['session']==child.pid,'original owned session/group changed')
    try:os.killpg(original_group,signal.SIGKILL);signals.append({'original_group':original_group,'leader_unreaped':True,'signal':9})
    except ProcessLookupError:pass
    cleanup_end=min(time.monotonic()+8,CURRENT.end if CURRENT is not None else deadline+8)
    signalled=set()
    while time.monotonic()<cleanup_end:
     capture()
     for number,(fd,row) in tracked.items():
      if not terminal(fd) and number not in signalled:
       signal.pidfd_send_signal(fd,signal.SIGKILL);signalled.add(number);signals.append({'original_descendant_pidfd':number,'start_ticks':row['start_ticks'],'signal':9})
     if leader_fd is not None and not terminal(leader_fd):
      signal.pidfd_send_signal(leader_fd,signal.SIGKILL)
     elif leader_fd is None:
      # Still an unreaped direct child, so this PID cannot name a replacement.
      try:os.kill(child.pid,signal.SIGKILL)
      except ProcessLookupError:pass
     reap_descendants()
     leader_done=os.waitid(os.P_PID,child.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
     if leader_done is not None and all_descendants_retired() and not(direct_children(os.getpid())-baseline-{child.pid}):break
     time.sleep(.02)
   except BaseException as cleanup:cleanup_errors.append({'type':type(cleanup).__name__,'message':str(cleanup)})
 finally:
  if child is not None:
   try:
    # Reap only after signals and descendant retirement. This is the sole
    # leader wait/reap point, including the pidfd_open-failure path.
    until=deadline if error is None else cleanup_end
    require(until is not None,'original signing cleanup deadline was not fixed')
    rc=child.wait(timeout=max(0,min(2,until-time.monotonic())));leader_reaped=True
    if error is None:require(time.monotonic()<deadline,'original verifier zero wait exceeded its deadline')
   except BaseException as exc:cleanup_errors.append({'type':type(exc).__name__,'message':str(exc)})
  leader_retired=leader_reaped and (leader_fd is None or (terminal(leader_fd) and 'Pid:\t-1\n' in P('/proc/self/fdinfo/'+str(leader_fd)).read_text(encoding='utf-8',errors='surrogateescape')))
  groups=set([original_group] if original_group is not None else[])|{row['pgid'] for fd,row in tracked.values()}
  absent=[]
  for group in sorted(groups):
   try:os.killpg(group,0)
   except ProcessLookupError:absent.append(group)
   except PermissionError:pass
  descendants_retired=all_descendants_retired()
  descendant_rows=[{**row,'original_pidfd_terminal':terminal(fd),'original_pidfd_reaped':'Pid:\t-1\n' in P('/proc/self/fdinfo/'+str(fd)).read_text(encoding='utf-8',errors='surrogateescape')} for fd,row in tracked.values()]
  if leader_fd is not None:os.close(leader_fd)
  for fd,row in tracked.values():os.close(fd)
 return {'original_child':identity,'exit_code':rc,'pidfd_available':leader_fd is not None,'pidfd_terminal_and_reaped':leader_retired and leader_fd is not None,
  'leader_reaped_after_original_group_cleanup':leader_reaped,'process_group_absent':len(absent)==len(groups),'original_groups_absent':absent,
  'all_original_descendants_retired':descendants_retired,'original_descendants':descendant_rows,'signals':signals,'cleanup_errors':cleanup_errors,'error':error}

class Runner:
 def __init__(self,args):
  self.args=args;self.start=time.monotonic();self.end=self.start+args.seconds;self.base=P(args.output)
  self.base.mkdir(mode=0o700);(self.base/'logs').mkdir(mode=0o700);(self.base/'tmp').mkdir(mode=0o700)
  self.tools={};self.tool_rows=[];self.rows=[];self.commands=[];self.selected=None;self.owner_guard=None
  enable_subreaper()
 def guard(self):
  require(time.monotonic()<self.end-10,'original fixed signing deadline ended; cleanup reserve retained')
  if self.owner_guard is not None:self.owner_guard()
 def save(self,name,obj):
  raw=(json.dumps(obj,sort_keys=True,indent=2,ensure_ascii=False)+'\n').encode();require(len(raw)<32*1024**2,'receipt byte bound exceeded')
  path=self.base/name
  with path.open('xb') as out:out.write(raw);out.flush();os.fsync(out.fileno())
  return {'path':str(path),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'f9':f9(path.lstat())}
 def resource(self):
  # This admission is called only before the next owned effect. A completed
  # large public copy may leave transient global IO pressure after retirement.
  # No failed command is retried and no owner/command deadline is extended.
  began=time.monotonic();original_end=self.end;wait_end=min(began+60,original_end-30)
  samples=[];waiting=False;admitted=False;failure=None;row=None
  def observe():
   available=int(next(s.split()[1] for s in P('/proc/meminfo').read_text(encoding='utf-8',errors='surrogateescape').splitlines() if s.startswith('MemAvailable:')))*1024
   def pressure(name):
    rows=[x for x in P('/proc/pressure',name).read_text(encoding='utf-8',errors='surrogateescape').splitlines() if x.startswith('full ')];require(len(rows)==1,'kernel full-pressure row absent')
    value=float(dict(x.split('=',1) for x in rows[0].split()[1:])['avg10']);require(math.isfinite(value),'nonfinite kernel pressure');return value
   return {'memory_available':available,'io_full_avg10':pressure('io'),'memory_full_avg10':pressure('memory')}
  def idle_guard():
   require(self.end==original_end,'original resource admission deadline changed')
   self.guard()
   require(not direct_children(os.getpid()),'resource admission requires all original direct children retired')
  try:
   while True:
    idle_guard();row=observe();now=time.monotonic()
    if waiting or row['io_full_avg10']>=10:
     waiting=True;samples.append({'observed_monotonic':now,**row})
     require(len(samples)<=64,'bounded IO admission observation roster exceeded')
    # Memory and all identity/CPU/kernel-envelope guards remain hard failures.
    require(row['memory_available']>4*1024**3 and row['memory_full_avg10']<1,
     'original 4GiB/memory1 verification resource gate not met: '+json.dumps(row))
    idle_guard()
    if row['io_full_avg10']<10:
     require(not waiting or time.monotonic()<wait_end,
      'original idle IO admission wait ended before a valid observation')
     admitted=True;return row
    require(time.monotonic()<wait_end,
     'original IO10 verification resource gate not met within bounded idle wait: '+json.dumps(row))
    time.sleep(min(1.0,max(0,wait_end-time.monotonic())))
  except BaseException as error:
   failure=failure_record(error);raise
  finally:
   if waiting:
    count=getattr(self,'resource_wait_count',0)+1;self.resource_wait_count=count
    self.save('logs/resource-admission-wait-'+str(count).zfill(4)+'.json',
     {'schema':'p4.post-native.idle-io-admission.v1','started_monotonic':began,
      'original_phase_end_monotonic':original_end,'wait_end_monotonic':wait_end,
      'maximum_wait_seconds':60,'phase_cleanup_reserve_seconds':30,
      'elapsed_seconds':time.monotonic()-began,'required_io_full_avg10_below':10,
      'required_memory_available_above':4*1024**3,'required_memory_full_avg10_below':1,
      'samples':samples,'admitted':admitted,'failure':failure,
      'waited_only_without_original_direct_children':True,'original_deadline_extended':False,
      'owned_commands_retried':False,'qualification_authority':False})
 def closure(self,keys):
  missing=[k for k in keys if k not in self.tools];require(not missing,'required public tool closure unavailable: '+','.join(missing))
  for k in keys:self.tools[k].bookends()
  return [self.tools[k].pin for k in keys]

def require_signature_report(raw,expected):
 require(re.fullmatch('[0-9a-f]{64}',expected)is not None,'publisher certificate digest malformed')
 require(len(raw)<=16*1024**2,'normal SDK37 verifier report exceeds original bound')
 text=raw.decode('utf-8');lines=text.splitlines()
 require(text.endswith('\n')and lines.count('Verifies')==1 and lines.count('Number of signers: 1')==1,
  'normal SDK37 verifier did not prove one actual signer')
 require(not any(line.startswith('Number of signers: ')and line!='Number of signers: 1'for line in lines),
  'normal SDK37 verifier reports another signer count')
 v2='Verified using v2 scheme (APK Signature Scheme v2): true'in lines
 v30='Verified using v3 scheme (APK Signature Scheme v3): true'in lines
 v3=v30 or 'Verified using v3.1 scheme (APK Signature Scheme v3.1): true'in lines
 require(v2 or v3,'normal APK signature is not verified v2-or-newer at API37')
 digests=[];stamps=[]
 for line in lines:
  if 'certificate SHA-256 digest:'not in line:continue
  # The same pinned SDK37 JAR actually emits these unscoped V2/V3.0 labels.
  # The command fixes min/max SDK to 37. Scoped/lineage/unknown labels retain
  # hard rejection; a source-stamp certificate never selects the publisher.
  stamp=re.fullmatch(r'Source Stamp Signer: certificate SHA-256 digest: ([0-9a-f]{64})',line)
  if stamp:stamps.append(stamp.group(1));continue
  match=re.fullmatch(r'(Signer #1|V2 Signer:|V3\.0 Signer:) certificate SHA-256 digest: ([0-9a-f]{64})',line)
  require(match is not None,'unreviewed SDK37 signing certificate report label')
  label,digest=match.groups()
  require(label!='V2 Signer:'or v2,'V2 signer is not the verified current scheme')
  require(label!='V3.0 Signer:'or v30,'V3.0 signer is not the verified current scheme')
  digests.append(digest)
 stamp_status=[line for line in lines if line.startswith('Verified for SourceStamp:')]
 require(stamp_status in ([],['Verified for SourceStamp: true'],['Verified for SourceStamp: false']),
  'unreviewed or duplicate SDK37 source-stamp status')
 require((stamp_status==['Verified for SourceStamp: true']and len(stamps)==1)
  or(stamp_status!=['Verified for SourceStamp: true']and not stamps),
  'source-stamp status and certificate roster differ')
 require(digests==[expected],'normal SDK37 single actual signer differs from the permanent certificate')
 # This is the canonical unique signer slot, not a verbatim SDK display label.
 # The unchanged raw SDK stdout remains pinned in the actual command record.
 return {'api':37,'one_actual_signer':True,'verified_v2':v2,'verified_v3_or_31':v3,
  'current_signers':[{'label':'Signer #1','sha256':expected}],'earlier_signers':[],
  'publisher_sha256':expected}

def badging(raw,app):
 text=raw.decode();lines=text.splitlines();packages=[s for s in lines if s.startswith('package: ')];require(len(packages)==1,'aapt2 package row is not unique')
 fields=dict(re.findall(r"([A-Za-z0-9_-]+)='([^']*)'",packages[0]))
 require(fields.get('name')==app['package'] and fields.get('versionName')==app['version'],'actual package or latest version name differs')
 require(re.fullmatch('[0-9]+',fields.get('versionCode','')) is not None,'actual version code malformed')
 code=int(fields['versionCode']);require(code>app['previous_code'],'actual latest version code did not advance from SELECTED41')
 minimum=[s for s in lines if s.startswith(('sdkVersion:','minSdkVersion:'))];target=[s for s in lines if s.startswith('targetSdkVersion:')]
 require(len(minimum)==1 and len(target)==1,'aapt2 SDK version rows incomplete')
 minimum=int(re.fullmatch(r"(?:sdkVersion|minSdkVersion):'([0-9]+)'",minimum[0]).group(1));target=int(re.fullmatch(r"targetSdkVersion:'([0-9]+)'",target[0]).group(1));require(minimum<=37,'APK cannot install on selected Android API37')
 require('application-debuggable'not in lines,'publisher package unexpectedly debuggable')
 native=[s for s in lines if s.startswith('native-code:')];abis=re.findall(r"'([^']+)'",native[0]) if len(native)==1 else[]
 return {'package':fields['name'],'version_name':fields['versionName'],'version_code':code,'previous_version_code':app['previous_code'],'min_sdk':minimum,'target_sdk':target,'aapt_native_abis':abis}

def xmltree(raw,app):
 text=raw.decode('utf-8');require(len(raw)<16*1024**2 and re.search(r'^\s*E: manifest\b',text,re.M),'normal manifest XML root absent')
 matches=re.findall(r'^\s*A: package="([^"]+)"',text,re.M);require(matches==[app['package']],'normal manifest XML package differs')
 require(re.search(r'^\s*E: application\b',text,re.M) is not None,'normal application element absent')
 for line in text.splitlines():
  if re.search(r'android:debuggable(?:\(|=)',line):
   require('0xffffffff'not in line.lower() and 'true'not in line.lower(),'normal manifest explicitly debuggable')
 return {'package':app['package'],'manifest_root_and_application_observed':True,'xmltree_sha256':hashlib.sha256(raw).hexdigest()}

def dex_header(header,size,adler,sha1):
 require(len(header)>=112 and header[:4]==b'dex\n' and header[7]==0,'standard DEX header absent')
 version=header[4:7].decode('ascii');require(version in ('035','037','038','039','040'),'DEX format requires a separate current-platform review: '+version)
 checksum=struct.unpack_from('<I',header,8)[0];fields=struct.unpack_from('<20I',header,32)
 declared,header_size,endian,link_size,link_off,map_off,*rest=fields
 require(declared==size and header_size==112 and endian==0x12345678,'DEX header size/endianness/whole-file length differs')
 require(checksum==adler&0xffffffff and header[12:32].hex()==sha1,'DEX Adler32 or SHA1 differs')
 require(map_off>=header_size and map_off%4==0 and map_off+4<=size,'DEX map offset outside file')
 require((link_size==0 and link_off==0)or(link_size>0 and link_off>=header_size and link_off+link_size<=size),'DEX link section range invalid')
 sections=[]
 for index,(label,width) in enumerate([('string_ids',4),('type_ids',4),('proto_ids',12),('field_ids',8),('method_ids',8),('class_defs',32),('data',1)]):
  count,offset=rest[index*2:index*2+2]
  require((count==0 and offset==0)or(count>0 and offset>=header_size and offset%4==0 and offset+count*width<=size),'DEX section range invalid '+label)
  sections.append({'name':label,'count':count,'offset':offset,'entry_bytes':width})
 return {'version':version,'header_size':header_size,'file_size':size,'adler32':checksum,'sha1':sha1,'map_offset':map_off,'sections':sections}

def elf_info(header,size,abi):
 require(len(header)>=64 and header[:4]==b'\x7fELF' and header[5]==1 and header[6]==1,'native library is not little-endian ELFv1')
 cls=header[4];machine=struct.unpack_from('<H',header,18)[0]
 allowed={'x86':(1,3),'x86_64':(2,62),'armeabi-v7a':(1,40),'armeabi':(1,40),'arm64-v8a':(2,183)}
 require(abi in allowed and (cls,machine)==allowed[abi] and struct.unpack_from('<H',header,16)[0]==3,'actual ELF ABI/type differs from ZIP library ABI')
 if cls==2:phoff=struct.unpack_from('<Q',header,32)[0];ehsize,phsize,phnum=struct.unpack_from('<HHH',header,52);expected=(64,56)
 else:phoff=struct.unpack_from('<I',header,28)[0];ehsize,phsize,phnum=struct.unpack_from('<HHH',header,40);expected=(52,32)
 require((ehsize,phsize)==expected and 0<phnum<=4096 and phoff+phsize*phnum<=size and phoff+phsize*phnum<=len(header),'ELF program header bounds differ')
 loads=[]
 for i in range(phnum):
  values=struct.unpack_from('<IIQQQQQQ' if cls==2 else '<IIIIIIII',header,phoff+i*phsize)
  if cls==2:kind,flags,offset,vaddr,paddr,filesz,memsz,align=values
  else:kind,offset,vaddr,paddr,filesz,memsz,flags,align=values
  if kind!=1:continue
  require(filesz<=memsz and offset+filesz<=size and (align in (0,1)or(align&(align-1)==0)),'ELF load segment malformed')
  require(offset%4096==vaddr%4096,'ELF PT_LOAD is incompatible with selected 4KiB mapping')
  loads.append({'offset':offset,'virtual_address':vaddr,'file_bytes':filesz,'memory_bytes':memsz,'alignment':align,'flags':flags})
 require(loads,'ELF native library has no load segments')
 return {'abi':abi,'elf_class':cls,'elf_machine':machine,'pt_load_4k_compatible':True,'load_segments':loads}

def archive_structure(apk,app):
 apk.bookends();entries=[];dex=[];native=[];total=0
 with os.fdopen(os.dup(apk.fd),'rb') as stream,zipfile.ZipFile(stream) as archive:
  infos=archive.infolist();names=[x.filename for x in infos];require(len(infos)<=100000 and len(set(names))==len(names),'duplicate or oversized ZIP roster')
  require(names.count('AndroidManifest.xml')==1 and names.count('classes.dex')==1,'standalone base APK manifest/classes missing')
  for item in infos:
   CURRENT.guard();path=pathlib.PurePosixPath(item.filename)
   require(not path.is_absolute() and '..'not in path.parts and '\\'not in item.filename and not item.flag_bits&1,'unsafe or encrypted ZIP member')
   require(not stat.S_ISLNK(item.external_attr>>16),'ZIP symbolic-link member forbidden')
   total+=item.file_size;require(item.file_size<=768*1024**2 and total<=3*1024**3,'APK uncompressed bound exceeded')
   isdex=item.filename.endswith('.dex')
   islib=len(path.parts)==3 and path.parts[0]=='lib' and item.filename.endswith('.so')
   count=0;digest=hashlib.sha256();prefix=bytearray();checksum=1;sha1=hashlib.sha1()
   with archive.open(item) as data:
    while True:
     value=data.read(1024**2)
     if not value:break
     CURRENT.guard();digest.update(value)
     if len(prefix)<1024**2:prefix.extend(value[:1024**2-len(prefix)])
     if isdex:
      if count+len(value)>12:checksum=zlib.adler32(value[max(0,12-count):],checksum)
      if count+len(value)>32:sha1.update(value[max(0,32-count):])
     count+=len(value)
   require(count==item.file_size,'ZIP member short read')
   row={'name':item.filename,'bytes':count,'sha256':digest.hexdigest(),'crc32':item.CRC,'compression_method':item.compress_type};entries.append(row)
   if isdex:
    proof=dex_header(bytes(prefix),count,checksum,sha1.hexdigest())
    with archive.open(item) as data:
     data.seek(proof['map_offset']);n=struct.unpack('<I',data.read(4))[0];require(0<n<=4096 and proof['map_offset']+4+n*12<=count,'DEX map-list bounds invalid')
     items=data.read(n*12);require(len(items)==n*12,'DEX map-list truncated')
    seen=set();last=-1;maps=[]
    for index in range(n):
     kind,unused,number,offset=struct.unpack_from('<HHII',items,index*12)
     require(kind not in seen and unused==0 and number>0 and offset<count and offset>last,'DEX map-list duplicate/type/order/range invalid')
     seen.add(kind);last=offset;maps.append({'type':kind,'count':number,'offset':offset})
    require(0 in seen and 0x1000 in seen,'DEX map lacks header or map-list entry');dex.append({**row,**proof,'map_entries':maps})
   if islib:native.append({**row,**elf_info(bytes(prefix),count,path.parts[1])})
  require(dex,'no validated standard DEX payload')
  require(app['required_abi'] in {row['abi'] for row in native},'required selected native ABI absent')
 apk.bookends()
 return {'entry_count':len(entries),'uncompressed_bytes':total,'all_zip_members_crc_checked':True,'duplicate_members':False,'entries':entries,'dex':dex,'native_libraries':native,'native_abis':sorted({row['abi'] for row in native}),'selected_kernel_page_size':4096,'dex_semantic_execution_proven':False,'runtime_qualified':False}
