"""Isolated admission logic fixtures, never production resource proof."""
import ast,hashlib,json,math,os,pathlib,subprocess,tempfile,types
ROOT=pathlib.Path('/tmp/cc15097a39fc-live-r3')
source=(ROOT/'sdk37-idle-resource-wait-candidate-r4.py').read_bytes()
assert hashlib.sha256(source).hexdigest()=='aec4a59d362753f3585249628253a1dfee51ef20586c28dcc53db498a4cb4778'
tree=ast.parse(source);runner=next(n for n in tree.body if isinstance(n,ast.ClassDef)and n.name=='Runner')
methods=[n for n in runner.body if isinstance(n,ast.FunctionDef)and n.name in('resource','save')]
diag=next(n for n in tree.body if isinstance(n,ast.FunctionDef)and n.name=='failure_record')
def require(v,m):
 if not v:raise RuntimeError(m)
def f9(s):return[s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
# Run the actual unchanged helper's task/children plus PPID fallback against
# real /proc, independently from the explicit pressure fixtures below.
child_node=next(n for n in tree.body if isinstance(n,ast.FunctionDef)and n.name=='direct_children')
child_ns={'P':pathlib.Path,'require':require}
exec(compile(ast.Module(body=[child_node],type_ignores=[]),'<actual-direct-children>','exec'),child_ns)
actual_direct_children=child_ns['direct_children']
class Clock:
 def __init__(self):self.now=0.0;self.sleeps=[]
 def monotonic(self):return self.now
 def sleep(self,seconds):assert 0<seconds<=1;self.sleeps.append(seconds);self.now+=seconds
class Reader:
 def __init__(self,observations):self.rows=observations;self.index=0
 def __call__(self,*parts):
  p='/'.join(map(str,parts)).replace('//','/');reader=self
  class Leaf:
   def read_text(self,**kwargs):
    row=reader.rows[min(reader.index,len(reader.rows)-1)]
    if p=='/proc/meminfo':return 'MemAvailable: '+str(row['memory_available']//1024)+' kB\n'
    if p=='/proc/pressure/io':return 'some avg10=0.0 avg60=0.0 avg300=0.0 total=0\nfull avg10='+str(row['io_full_avg10'])+' avg60=0.0 avg300=0.0 total=0\n'
    if p=='/proc/pressure/memory':
     reader.index+=1;return 'some avg10=0.0 avg60=0.0 avg300=0.0 total=0\nfull avg10='+str(row['memory_full_avg10'])+' avg60=0.0 avg300=0.0 total=0\n'
    raise AssertionError(p)
  return Leaf()
def row(io,mem=8*1024**3,psi=.34):return {'memory_available':mem,'io_full_avg10':io,'memory_full_avg10':psi}
tests=[]
def run_case(name,observations,phase_end,expect_ok,expected_time,live_child=False,guard_error_after=None):
 clock=Clock();reads=Reader(observations)
 ns={'json':json,'hashlib':hashlib,'math':math,'os':os,'P':reads,'time':clock,'require':require,'f9':f9,'direct_children':actual_direct_children}
 cl=ast.ClassDef(name='IsolatedRunner',bases=[],keywords=[],body=methods,decorator_list=[])
 exec(compile(ast.fix_missing_locations(ast.Module(body=[diag,cl],type_ignores=[])),'<isolated-reviewed-method>','exec'),ns)
 with tempfile.TemporaryDirectory(prefix='p4-idle-admission-test-')as td:
  r=ns['IsolatedRunner']();r.end=phase_end;r.base=pathlib.Path(td);(r.base/'logs').mkdir()
  calls=[]
  def guard():
   calls.append(clock.now)
   require(clock.now<r.end-10,'original test deadline guard')
   if guard_error_after is not None and clock.now>=guard_error_after:raise RuntimeError('original owner guard rejected')
  r.guard=guard;child=None;error=None;value=None
  try:
   if live_child:child=subprocess.Popen(['/usr/bin/python3','-c','import time;time.sleep(10)'])
   try:value=r.resource()
   except RuntimeError as e:error=str(e)
  finally:
   if child is not None:child.terminate();child.wait(timeout=3)
  assert(error is None)==expect_ok,(name,error)
  assert clock.now==expected_time,(name,clock.now,expected_time)
  assert r.end==phase_end
  logs=[json.loads(p.read_bytes())for p in(r.base/'logs').iterdir()]
  if logs:
   assert len(logs)==1 and logs[0]['admitted']==expect_ok and len(logs[0]['samples'])<=64
   assert logs[0]['wait_end_monotonic']==min(60,phase_end-30)
   assert logs[0]['owned_commands_retried']is False and logs[0]['original_deadline_extended']is False
  if expect_ok:assert value['io_full_avg10']<10
  if live_child:assert error=='resource admission requires all original direct children retired'and not logs
  tests.append({'name':name,'passed':True,'simulated_admission_seconds':clock.now,'guard_calls':len(calls),'logs':len(logs),'real_child_used':live_child,'error':error})
run_case('actual_R3_pressure_value_then_recovery',[row(13.37),row(9.99)],600,True,1)
run_case('persistent_IO_stops_at_60_seconds',[row(13.37)],600,False,60)
run_case('original_30_second_cleanup_reserve_preserved',[row(13.37)],35,False,5)
run_case('memory_floor_remains_immediate_hard_failure',[row(13.37,4*1024**3)],600,False,0)
run_case('owner_guard_failure_is_not_waited_through',[row(13.37)],600,False,1,guard_error_after=1)
run_case('actual_live_direct_child_refuses_admission',[row(9)],600,False,0,live_child=True)
result={'schema':'p4.idle-resource-admission.isolated-regression.v1','tests':tests,'all_passed':True,'production_resource_admission':False,'source_sha256':hashlib.sha256(source).hexdigest(),'pressure_and_clock_are_explicit_test_fixtures':True}
out=ROOT/'IDLE-RESOURCE-REGRESSION-R4.json';out.write_text(json.dumps(result,sort_keys=True)+'\n');print(json.dumps(result,sort_keys=True))
