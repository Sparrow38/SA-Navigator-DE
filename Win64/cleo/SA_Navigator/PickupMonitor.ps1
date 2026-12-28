Start-Transcript -Path (Join-Path $PSScriptRoot "PickupMonitor.log") -Force
try {
$ErrorActionPreference='Stop'
$p=Get-Process SanAndreas | Select-Object -First 1
if (!$p) { throw 'Start GTA first' }
$exe=$p.MainModule.FileName
if ((Get-Item $exe).Length -ne 89497064) { throw 'Unsupported executable size' }
$out=Join-Path (Split-Path $exe) 'cleo\SA_Navigator\live.ini'
if (!(Test-Path (Split-Path $out))) { throw 'Install CLEO folder first' }
# Resolve the Windows known Documents folder, including OneDrive redirection.
$languageFile=Join-Path (Split-Path $out) 'language.ini'
$languageCode=-1
try {
    $documents=[Environment]::GetFolderPath([Environment+SpecialFolder]::MyDocuments)
    if ([string]::IsNullOrWhiteSpace($documents)) { throw 'Documents folder unavailable' }
    $config=Join-Path $documents 'Rockstar Games\GTA San Andreas Definitive Edition\Config\WindowsNoEditor\GameUserSettings.ini'
    $content=Get-Content -LiteralPath $config -Raw
    $match=[regex]::Match($content,'(?m)^\s*Language\s*=\s*\(\s*Language\s*=\s*(\d+)\s*[,)]')
    if ($match.Success) { $languageCode=[int]$match.Groups[1].Value }
} catch { Write-Warning ('Language detection: '+$_.Exception.Message) }
try {
    $startStamp=([DateTimeOffset]$p.StartTime).ToUnixTimeMilliseconds()
    $languageText="[Language]`r`nCode=$languageCode`r`nStamp=$startStamp`r`n"
    [IO.File]::WriteAllText($languageFile,$languageText,[Text.Encoding]::ASCII)
    Write-Output "Game language code: $languageCode"
} catch { Write-Warning ('Language output: '+$_.Exception.Message) }
Add-Type -TypeDefinition @'
using System; using System.IO; using System.Text; using System.Runtime.InteropServices; using System.Threading;
public static class PickupMonitor {
[DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint a,bool i,int p);
[DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
[DllImport("kernel32.dll",SetLastError=true)] static extern bool ReadProcessMemory(IntPtr h,IntPtr a,byte[] b,UIntPtr n,out UIntPtr got);
[DllImport("kernel32.dll",SetLastError=true)] static extern bool WriteProcessMemory(IntPtr h,IntPtr a,byte[] b,UIntPtr n,out UIntPtr got);
static byte[] ReadGps(IntPtr h,long a){byte[] b=new byte[40];UIntPtr n;if(!ReadProcessMemory(h,new IntPtr(a),b,(UIntPtr)40,out n)||n.ToUInt64()!=40)throw new Exception("GPS read failed");return b;}
static bool Active(byte[] b){return b[20]==5&&b[32]==64&&b[33]==3&&b[34]==83;}
static bool Empty(byte[] b){return b[20]==1&&b[34]==0&&((b[32]==1&&b[33]==0)||(b[32]==0&&b[33]==1));}
static void WriteGps(IntPtr h,long a,byte[] b){UIntPtr n;if(!WriteProcessMemory(h,new IntPtr(a),b,(UIntPtr)b.Length,out n)||n.ToUInt64()!=(ulong)b.Length)throw new Exception("GPS write failed");}
static string seen=""; static byte[] owned=null, desired=null; static long ownedAddr=0;
static bool Own(byte[] b,long a){if(owned==null||ownedAddr!=a||!Active(b))return false;for(int i=0;i<16;i++)if(b[i]!=owned[i])return false;return true;}
static void LogGps(string path,string msg){File.AppendAllText(Path.Combine(Path.GetDirectoryName(path),"gps_monitor.log"),msg+Environment.NewLine);}
static void Gps(IntPtr h,long image,string path){
 string file=Path.Combine(Path.GetDirectoryName(path),"gps.ini");if(!File.Exists(file))return;
 string cmd=null;using(var stream=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete))using(var reader=new StreamReader(stream))foreach(string line in reader.ReadToEnd().Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries))if(line.StartsWith("Command=",StringComparison.OrdinalIgnoreCase))cmd=line.Substring(8).Trim();
 if(cmd==null)return;
 if(cmd!=seen){string[] v=cmd.Split(':');long stamp;if(v.Length!=6||!long.TryParse(v[0],out stamp)||Math.Abs((DateTime.UtcNow.Ticks-621355968000000000L)/10000L-stamp)>5000)return;
 if(v[2]=="clear")desired=null;else if(v[2]=="set"){var c=System.Globalization.CultureInfo.InvariantCulture;float x=float.Parse(v[3],c),y=float.Parse(v[4],c),z=float.Parse(v[5],c);if(float.IsNaN(x)||float.IsNaN(y)||float.IsNaN(z)||Math.Abs(x)>4000||Math.Abs(y)>4000||Math.Abs(z)>2000)throw new Exception("Invalid coordinates");desired=new byte[12];Array.Copy(BitConverter.GetBytes(x),0,desired,0,4);Array.Copy(BitConverter.GetBytes(y),0,desired,4,4);Array.Copy(BitConverter.GetBytes(z),0,desired,8,4);}else return;seen=cmd;
 }
 if(desired==null&&owned==null)return;
 // 250 contiguous radar records, confirmed in diagnostic dump; coordinate field at +0x18.
 long first=image+0x542A7B8;byte[] table=new byte[250*48];UIntPtr got;
 if(!ReadProcessMemory(h,new IntPtr(first),table,(UIntPtr)table.Length,out got)||got.ToUInt64()!=(ulong)table.Length)return;
 long active=0,free=0;int count=0;byte[] r=new byte[40];
 for(int i=0;i<250;i++){Array.Copy(table,i*48,r,0,40);if(BitConverter.ToUInt32(r,16)!=0x3F800000)continue;long a=first+i*48;if(Active(r)){active=a;count++;}else if(free==0&&Empty(r))free=a;}
 if(count>1)return;
 if(active!=0){byte[] b=ReadGps(h,active);if(!Own(b,active)){owned=null;ownedAddr=0;return;}if(desired==null){byte[] flags=new byte[16];Array.Copy(b,20,flags,0,16);flags[0]=1;flags[12]=0;flags[13]=1;flags[14]=0;WriteGps(h,active+20,flags);owned=null;ownedAddr=0;LogGps(path,"CLEAR RVA="+(active-image).ToString("X"));return;}
 bool same=true;for(int i=0;i<12;i++)if(b[i]!=desired[i])same=false;if(same)return;WriteGps(h,active,desired);owned=ReadGps(h,active);LogGps(path,"MOVE RVA="+(active-image).ToString("X"));return;}
 owned=null;ownedAddr=0;if(desired==null||free==0)return;byte[] f=ReadGps(h,free);if(!Empty(f)||BitConverter.ToUInt32(f,16)!=0x3F800000)return;
 Array.Copy(desired,f,12);Array.Copy(BitConverter.GetBytes(BitConverter.ToUInt32(f,12)+1),0,f,12,4);f[20]=5;f[32]=64;f[33]=3;f[34]=83;WriteGps(h,free,f);owned=ReadGps(h,free);ownedAddr=free;LogGps(path,"CREATE RVA="+(free-image).ToString("X")+" "+BitConverter.ToString(owned));
}
public static void Run(int pid,long image,string path) {
IntPtr h=OpenProcess(0x438,false,pid); if(h==IntPtr.Zero) throw new Exception("OpenProcess failed");
try { byte[] b=new byte[620*36]; string last="",lastError=""; long addr=image+0x521f804; Console.WriteLine("Reading at 0x"+addr.ToString("X"));
while(!System.Diagnostics.Process.GetProcessById(pid).HasExited) {
UIntPtr got; bool ok=ReadProcessMemory(h,new IntPtr(addr),b,(UIntPtr)b.Length,out got)&&got.ToUInt64()==(ulong)b.Length;
var chunks=new string[15]; int[] counts=new int[3], totals=new int[3], unknown=new int[3];
var records=new System.Collections.Generic.List<string>[] {new System.Collections.Generic.List<string>(),new System.Collections.Generic.List<string>(),new System.Collections.Generic.List<string>()};
if(ok) for(int i=0;i<620;i++){int o=i*36,m=BitConverter.ToUInt16(b,o+8),t=b[o+12]; int g=m==954?0:m==1253?1:m==953?2:-1; if(g<0)continue; totals[g]++; int active=g==1?20:3; if(t!=0&&t!=active){unknown[g]++;continue;} if(t==active)counts[g]++; if(t==active) records[g].Add(BitConverter.ToString(b,o,6).Replace("-",""));}
for(int g=0;g<3;g++){if(totals[g]>50||unknown[g]!=0||records[g].Count>50)ok=false; for(int j=0;j<50;j++)chunks[g*5+j/10]+=(j<records[g].Count?records[g][j]:"------------");}
byte[] tags=new byte[1600]; UIntPtr tg; bool tagOk=ReadProcessMemory(h,new IntPtr(image+0x5227BB0),tags,(UIntPtr)tags.Length,out tg)&&tg.ToUInt64()==1600;
var tagFlags=new StringBuilder(); if(tagOk) for(int i=0;i<100;i++){long ptr=BitConverter.ToInt64(tags,i*16); byte[] obj=new byte[20]; UIntPtr n; if(ptr<65536 || !ReadProcessMemory(h,new IntPtr(ptr),obj,(UIntPtr)20,out n)||n.ToUInt64()!=20){tagOk=false;break;} float x=BitConverter.ToSingle(obj,8),y=BitConverter.ToSingle(obj,12),z=BitConverter.ToSingle(obj,16); if(float.IsNaN(x)||float.IsNaN(y)||float.IsNaN(z)||x<0||x>3000||y>0||y< -3000||z< -20||z>200){tagOk=false;break;} tagFlags.Append(tags[i*16+8]>=254?'1':'0');} ok=ok&&tagOk;
string diagnostic="total="+String.Join("/",totals)+" active="+String.Join("/",counts)+" unknown="+String.Join("/",unknown)+" bytes="+got.ToUInt64();
if(ok){lastError="";string state=String.Join("",chunks)+tagFlags.ToString(); var sb=new StringBuilder("[Live]\r\n"); sb.AppendLine("Stamp="+(DateTime.UtcNow.Ticks-621355968000000000L)/10000000L); for(int i=0;i<15;i++)sb.AppendLine("C"+i+"="+chunks[i]); sb.AppendLine("Tags="+tagFlags.ToString()); string tmp=path+".tmp"; File.WriteAllText(tmp,sb.ToString(),Encoding.ASCII); try{if(File.Exists(path))File.Replace(tmp,path,null);else File.Move(tmp,path);}catch(IOException){File.Delete(tmp);} if(state!=last){Console.WriteLine("LIVE "+diagnostic);File.AppendAllText(Path.Combine(Path.GetDirectoryName(path),"monitor_diagnostic.log"),"LIVE "+diagnostic+Environment.NewLine);last=state;}}
else {if(File.Exists(path))File.Delete(path);if(diagnostic!=lastError){Console.WriteLine("INVALID "+diagnostic);lastError=diagnostic;File.AppendAllText(Path.Combine(Path.GetDirectoryName(path),"monitor_diagnostic.log"),diagnostic+Environment.NewLine);}} try{Gps(h,image,path);}catch(Exception e){File.AppendAllText(Path.Combine(Path.GetDirectoryName(path),"gps_monitor.log"),"ERROR "+e.Message+Environment.NewLine);} Thread.Sleep(400);
}
}finally{CloseHandle(h);if(File.Exists(path))File.Delete(path);}
}}
'@
Remove-Item $out -ErrorAction SilentlyContinue
try { [PickupMonitor]::Run($p.Id,$p.MainModule.BaseAddress.ToInt64(),$out) } finally { Remove-Item $out -ErrorAction SilentlyContinue }

} finally { Stop-Transcript }
