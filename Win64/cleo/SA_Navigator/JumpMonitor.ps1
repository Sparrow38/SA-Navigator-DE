$log = Join-Path $PSScriptRoot "JumpMonitor.log"
Set-Content -Path $log -Value "Starting jump monitor v27"
try {
$ErrorActionPreference = 'Stop'
$p = Get-Process -Name SanAndreas | Select-Object -First 1
Add-Type -TypeDefinition @'

using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class JumpProbe {
 static string LogPath; static void Log(string s){Console.WriteLine(s);System.IO.File.AppendAllText(LogPath,DateTime.Now.ToString("HH:mm:ss")+" "+s+Environment.NewLine);}
 [StructLayout(LayoutKind.Sequential)] struct MBI { public IntPtr BaseAddress, AllocationBase; public uint AllocationProtect; public UIntPtr RegionSize; public uint State, Protect, Type; }
 [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint access,bool inherit,int pid);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
 [DllImport("kernel32.dll")] static extern UIntPtr VirtualQueryEx(IntPtr h,IntPtr addr,out MBI m,UIntPtr len);
 [DllImport("kernel32.dll")] static extern bool ReadProcessMemory(IntPtr h,IntPtr addr,byte[] buf,UIntPtr size,out UIntPtr read);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool WritePrivateProfileString(string section,string key,string value,string path);
 static bool Valid(IntPtr h,long addr,byte[] block,byte[][] patterns,Dictionary<uint,List<int>> index,out string state){
 state=null; UIntPtr got;if(!ReadProcessMemory(h,new IntPtr(addr),block,(UIntPtr)block.Length,out got)||got.ToUInt64()!=(ulong)block.Length)return false;
 char[] flags=new char[70]; bool[] seen=new bool[70];
 for(int i=0;i<70;i++){int off=i*68; List<int> ids;if(!index.TryGetValue(BitConverter.ToUInt32(block,off),out ids))return false;int match=-1;foreach(int id in ids){bool ok=true;for(int j=0;j<64;j++)if(block[off+j]!=patterns[id][j]){ok=false;break;}if(ok){if(match!=-1)return false;match=id;}}if(match<0||seen[match]||block[off+64]>1||block[off+65]>1)return false;seen[match]=true;flags[match]=block[off+64]==1?'1':'0';}state=new string(flags);return true;
 }
 public static void Run(int pid,string[] hex,string output,string logPath) {
 LogPath=logPath; Log("Scan start PID="+pid);
 var patterns=new byte[hex.Length][]; var index=new Dictionary<uint,List<int>>();
 for(int i=0;i<hex.Length;i++){patterns[i]=new byte[64];for(int k=0;k<64;k++)patterns[i][k]=Convert.ToByte(hex[i].Substring(k*2,2),16);uint key=BitConverter.ToUInt32(patterns[i],0);if(!index.ContainsKey(key))index[key]=new List<int>();index[key].Add(i);}
 IntPtr h=OpenProcess(0x410,false,pid);if(h==IntPtr.Zero)throw new Exception("OpenProcess: "+Marshal.GetLastWin32Error());
 try { long addr=0; int hits=0; var candidates=new List<long>(); var buf=new byte[1048576+67]; var seen=new HashSet<long>();
 while(addr<0x7fffffffffffL){MBI m;if(VirtualQueryEx(h,new IntPtr(addr),out m,(UIntPtr)Marshal.SizeOf(typeof(MBI)))==UIntPtr.Zero)break;long start=m.BaseAddress.ToInt64(),size=(long)m.RegionSize.ToUInt64(),end=start+size;if(end<=addr)break;addr=end;
 if(m.State!=0x1000 || (m.Protect&0x100)!=0 || (m.Protect&0xff)==1 || (m.Protect&0xff)==0 || (m.Protect&0xff)==0x10)continue;
 for(long pos=start;pos<end;pos+=1048576){int want=(int)Math.Min(buf.Length,end-pos);UIntPtr got;ReadProcessMemory(h,new IntPtr(pos),buf,(UIntPtr)want,out got);int n=(int)got.ToUInt64();for(int k=0;k+68<=n && k<1048576;k+=4){List<int> ids;if(!index.TryGetValue(BitConverter.ToUInt32(buf,k),out ids))continue;foreach(int id in ids){bool ok=true;for(int t=4;t<64;t++)if(buf[k+t]!=patterns[id][t]){ok=false;break;}if(ok && seen.Add(pos+k)){Log(String.Format("id={0} address=0x{1:X} flags={2},{3} tail={4},{5}",id,pos+k,buf[k+64],buf[k+65],buf[k+66],buf[k+67]));hits++; candidates.Add(pos+k);}}}}
 } Log("Total matches: "+hits+" candidates="+candidates.Count);
 var block=new byte[70*68]; var active=new List<long>();
 foreach(long candidate in candidates){string state;if(Valid(h,candidate,block,patterns,index,out state)){active.Add(candidate);Log("Validated "+candidate.ToString("X")+" flags="+state);}}
 if(active.Count==0)throw new Exception("No complete array found");
 foreach(long candidate in active)Log("LIVE candidate: "+candidate.ToString("X"));
 string previous="";
 while(true){var states=new HashSet<string>(); var detail=new System.Text.StringBuilder();
 foreach(long candidate in active){string flags;if(!Valid(h,candidate,block,patterns,index,out flags))continue;
 states.Add(flags);detail.Append(candidate.ToString("X")+"="+flags+" ");}
 if(states.Count==0)throw new Exception("All arrays unavailable; restart monitor");
 string report=detail.ToString();if(report!=previous){Log(report);previous=report;}
 int n=0; foreach(string state in states){if(!WritePrivateProfileString("Live","J"+n,state,output))throw new Exception("Cannot write candidate");n++;}
 string value=DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString()+":"+n;
 if(!WritePrivateProfileString("Live","State",value,output))throw new Exception("Cannot write status INI");
 System.Threading.Thread.Sleep(400);}
 }finally{CloseHandle(h);}
 }
}

'@
$patterns = @(
'c342014540b3134590b142420bf40145a62114453422544248a1fc444fe80f454425b740b8060245634e1145fa9c6742c7d70145f5ed1045fa6dd741f4010000',
'aa8207454cf0154598ae6a42a0db07452e6316452dd28342022c08458a96154546f6514272c90845f0bc1645562e9042c1810b456339154560a54b42f4010000',
'b1fd16450787a8444625064117441745edc7a944b8c082419bce1a45d4cba544438b6041ed6e1b45cecaaa440e2d154202e519457456aa443a239e41f4010000',
'602216451335aa44a52c09417ec7164527e3aa445296a441cdc8144543bdac4473f95d410b1b17454de4ad441f74144259cc1645ce0dae44356fb241f4010000',
'68db2d455bef09457dd02d41023d2e45ad270a45ec2f9c41e9fb2a45d68708455430b64097632b45328f0b453ef917427d6a2c45a59a094544e99241f4010000',
'6409b9440d4afe4440a43741268fb94435f6fe44ce19b541e9f2b844349e0145f775864117c5b94416210245af94f741fc23ba44611001451136a541f4010000',
'4097f644fafa2145925c3c412282f744fa3a22458738b5418284fe442d0e20457a141f41b6c7ff44c72724451ec54b42a2f5fa44054522450612e141f4010000',
'7238cc4465d31545fdf62c4172d8cc44652316452cc3a741e3ddc94422f11845c05bf83f0133cf4422311945efb8ee417045cd44a58418452b189441f4010000',
'16520445a4dd14450de0f8414a9504452a491545d33c114218460645e7421445aed8ae416ab6064557f0154542be1f42a3010545c38015455bf10042f4010000',
'e84d02c54e551cc57a58f341060302c582081cc5a3121642382704c5a13c1bc5f5ca0b42c89903c511ba1ac513503b42b15603c57d071cc57dae1442f4010000',
'49ac0345713daf42448bff41c3600445295cd842082c4042ab92054590c280421b2fbe41117107455c8fec421cda6042ef5e06452e509942b9cd3342f4010000',
'a57503c5af7bdac46dc54243911703c5676ad9c4f3b04c43a8d402c5080ad8c4781c36430e7b01c512b1d5c4e8595943ad7202c54c52d6c44c064943f4010000',
'b1570fc504e72fc570df8341c59d0ec5e6312ec528fedc4117bb0dc556d730c5b6a6eb402b290cc594412dc5f5f9124219d50cc553ea2fc5fc98b641f4010000',
'd29ed642628e1745b2bf9c41bef0e4422ef31745e4f2df418f42004395d217459d118b411f0509436de619459c554042368def423e1a1945cdbbdd41f4010000',
'e28460c41a29284545292942a4ba5ec4427d284563ae3c42baa272c4b56e2545f8f50f42ce1064c4596f2745bef0964258e668c4eb7f2545e7cc4d42f4010000',
'3411ac4224aa77c398ff44403ee8bb429ebe6ec30f9c4041984ebc424c5f85c31fd2edc0f4ddd942df1f74c38262b441ed1eae42290585c3780b1d41f4010000',
'daad1e432cb321c346947a404aeb2243c0cb1ec33a01064190d02943e19a29c31383a44090d02d437b341bc30c029c4127413743625017c3a0895941f4010000',
'523896c2cecc74418eb97b40e2fa8ac2cdcca0418c4a4e419ba691c20de00642a0f81541229f65c20de016423c4ebf41caf48cc2cb505f4288637141f4010000',
'adcb2bc2ae294a4248509240799812c2283e6042575b144170c143c2de42904252da2fc0e959bfc1642ea24208bd8441eb332ac2f5bb9a42107afc40f4010000',
'07301f442c8e02c45f18844107302044f87a01c40389a941fa381d446b0609c4c807684122b52244238507c4da2cf841a14a1d4476bd07c4daacc741f4010000',
'6081da44273f4244bafc3441e6ecda44018e4344363c7a412960d9446c9e4d44341107411d0edc4446ed4e44b5b7a0417b01da448eda4744857c4a41f4010000',
'eac4d5420da882c3750256408e35e34242ac7ec32d431341f41ba842e09c7cc38cb9e14046d4c942d6c56ec3da8a704110e9b942989e7ec360762241f4010000',
'ff9c04451254b642b94d0b428f1705453cb0c64215dd1f42e0ea02458a3fb6425316f141706503459416d842b94d26424a460445ab0fb0425fd82042f4010000',
'0c74b3c3984c55c1c3a424427c31a5c364cccdc0290b4342721ab0c31ac0c14166c4fb416803a0c3744605421f343042d520b3c3302a7a417ae52642f4010000',
'540022c533339144e561664272a521c57be49144ef38784266a021c591c49844dff123429a431fc521079b4445585442f40021c5362797442d325642f4010000',
'05620fc55bf48844ee6da542651f0fc5177989446882ad42cf3113c52df78744509e5c421ba112c53b848b44e06d9242b13b11c549558a44a05a9a42f4010000',
'7cae16c50e33344458f91342a45a16c50e733544767e21421feb17c5ef2d3444767e0a42011e15c52d78354458f92a42b47f16c52d253344cdbb1942f4010000',
'927004c55eec664491adaa42d01a04c516eb67441799b442eb8301c5128b634480ea7842292e01c55a2c6b444a4cb642105a02c550e4694476efaa42f4010000',
'231eeec4be815d43d162104223aeedc4d22f61436bfc1d423d84eac47937574312f216423d14eac4097a67433c4e3c424121edc406225b43dda41f42f4010000',
'1940d3c4196425c397907a419394d2c4d1021fc37f7ba0411374d8c4608505c368ccf53f512ed6c4a285eec27e7be041199cd6c4429e0ec34bc86941f4010000',
'2786d8c4d084b7c3e09c804101f5d7c44002b5c316fba2412a78dec4c5cdbdc38d062e4104e7ddc44b79aec3ce19c841e43adac457b4b1c3e4836341f4010000',
'e4c1f6c4654608c463dd14427444f6c41d4507c459062342bdfcefc4ad770bc4f39f12429f17eec4d51304c4112558424bddf2c468c706c430fb2042f4010000',
'ecfd2c45f06e93c452298942ee482d4594ef92c472d9914271882f450c0c96c4be30c24185463045bab391c4aaa0ae427fe02c45211694c4aed69542f4010000',
'873a0c454a181ac5083d484149e00c45f8cf19c5288f8d4171b00b45002b18c5f0c94741853e0d45aee217c5b003f9411d0c0c4539e318c5b97c8641f4010000',
'853f0c45475c24c55dfe49411bdb0c45ab1724c58fe48d416f020c45451a26c5012b4c4131180d45a9d525c5500dee411edb0b4548ac25c566088341f4010000',
'133e114554cfbcc4ad69c741d1851145bc60bcc45bb1e84141af0e4593c3bdc41214ab41c72a0f45416bbbc48e751d4276b60f451053bdc447f2ee41f4010000',
'60bdca440b1f8bc45ded6f425c27cb44259e8ac47d9d7e427fcac844f12887c406b01e423d1acd440ba886c46aeda74241f4c94498b988c4abbe8142f4010000',
'74bed1447f2d71c44fef7e42de2ad244c7ee6fc4373a8742b150d044bace77c41cbc4342a198d344029076c4d0d3a442347cd2445f4974c43b7f8342f4010000',
'1c9bcf440f2879c49a3bf241962fd144c14577c4d7f40c42d321cf440caf7cc4b8c0b741b1d1d344fc767bc448322a42fe24d3445a687dc49eaf0e42f4010000',
'a4f0ab435e1ed0c4e2d804425c0faf43c474cfc42aba1942f3dfa5439f0cd5c444fac140e9c8b9434d04d4c4e2298342c0fca843c49fd1c41bef1242f4010000',
'63543944960d8ec4c297bb41233f3a44ce268dc45c31e141b70a3144b4028fc41ec97c4177f53144903c8cc448320f423a47334490118ec4f920cc41f4010000',
'7c3cae4424d1b6c4e63f2a417ea7ae441053b6c4e63f6241b91cae44f22db5c4c2394941b1a0b044deafb4c44703b741bf60ae44bf5ab5c4fb4b8941f4010000',
'd80ac644f9409943500db0417294c64441a29f435ae4cf41da41c044d43b9243a2c58c4174cbc044a41fb343935821422e5dc3449da9a5436132bd41f4010000',
'00700045f37f27c548504e4134d30045973027c5bec1904195eafa44116128c552271a411b66fb44794f26c5509e00421f92fe447dd427c5e9485341f4010000',
'a70012444201dec41e385741a7001344fa6fddc4f0168841026e1c44b885dfc4eb044c41026e1d44e0c1ddc4598602420ba21544654fdec4576c8841f4010000',
'539f074550b3174588966d422be30745ea1c1845aa31804278d10845c07b17452db2de4178210945fe0d1945d38d9c42bf330b45294e1845e9261742f4010000',
'8cdd074530a40d451c7c3841b226084514e20d4534807641c66f0545111b0d45302a2441ecb80545cb6c0e451069b9419d490645468e0d45499d5a41f4010000',
'c56e0ac52f0f9dc38ec60f42f9490ac5f1049ac3e07e24425b020bc5216fa5c3a7f91a4263b609c5e364a2c34b6a4a42a17f0ac5eee2a2c3300c2a42f4010000',
'5814f244f658f6c41ceb674158b4f2445eaaf5c4e0ada641625af7442d2bf7c48ef5ab41f622fa44b5d1f5c4d1d10f426e11f5444772f5c44d95ca41f4010000',
'65ec0945ebfee6c42c437441653c0a45ffece5c44469b741387c0945d20bedc49690d740be670b452e4bebc4f2b0e6416fb50945c8b0e8c490b1ae41f4010000',
'dadf92445d68d4c4dd248241ee6d93445dc8d3c477bed341b7f89044603eccc44c95a34183859544a86fcac4eeab34426fdd9344c96dcfc45ae4e841f4010000',
'a23c0e456d0baac48cecda41a28c0e456d6ba9c45a240d42bf890d452e28a4c496c3ac41d3df0e452e88a3c412432142e6fa0d450869a6c4fea50242f4010000',
'4dbd1145276707c5f8317141f12d1245271707c53aa3af41778c11450c5c08c5afb64441f180134572fa07c5c0db10423d0e124524e508c5006fb341f4010000',
'ed763045285cc6c4c64b5341edc63045144ec5c4355eb841cc0c2e454b8fc6c418045a4154632e450dc5c1c439b42742f1512f458c7cc5c45463a641f4010000',
'd39a194592a620c5c2a87241d3ea1945925620c5c7bab3410e751945676422c575029d4188911a45294a22c5b69500420b6e1945971c22c5fec3bf41f4010000',
'7fbee444e15415c59ca26e417f5ee544e10415c5447aa7415761e444274e14c52c653441d105e644273e14c5fc98c4413409e64487f113c5e9c89b41f4010000',
'd7a7e544114d1dc5aa825641d747e6442f021dc5419397415be5ef440dc51dc512833e411f86f0449df71cc55374ea4114f8ea444e1e1ec5d645b641f4010000',
'9b632445bfe703c58e7540411de92445bf9703c58930b141dca02145bb1304c50f1c9d41ced32245098e03c5a9b5fe41330b2345c85204c58104ad41f4010000',
'cddc124531b29dc4bde3d141cd2c134531129dc4b30cfe4156790f45f4b69fc438f895412ecd0f4564b49ac430aa1a42678d1045a8339ec4011e1742f4010000',
'6dca7c44990b9fc4302aa3416dca7d44998b9ec4fef6e341806b8244ecf8a0c4bc969e4180eb824478659dc4166a384264ab81440e109ec410faca41f4010000',
'3fad74c4505c7cc31a911542730072c4ce1942c312b48a42f7be91c42c4573c3e8f26340d14285c41ac032c3e690664255d581c41a203bc300005842f4010000',
'433d25c5fe7742440ae82242f16424c58eba4344f6396d42cc9725c557b036444c770b42ae5a24c5e7f2374438c95542c09524c5b37a3d44d7525042f4010000',
'd5eb1dc5a0c391447b5456428d1a1dc562899244850b8342d49b1fc5207d954452f80e428e6a1bc5900a974400208e42711c1dc59a3d954460a56542f4010000',
'12c0e0c4032197446a6ff741cafedfc421c69744b5b72142fde9e2c426a29c4422974d415909dec478ea9d44e8ea5042aaafe0c4a4cc9a4421df1742f4010000',
'd06026c59861bf44b1e14142d01026c54609c044bbb86742f9ac26c5597bc044b2aed741a7c425c5e96dc344a2148042d22626c53574bf4424977242f4010000',
'cb9ed3c42d6d8a4458ca5042970bd3c4e52b8b442e6e7942fb19d0c4b288884406123442c786cfc460108d4440138b42a235cec47e448b44716c4b42f4010000',
'368b06c5dda6e6c2ba6b1b4288a305c5a973d9c23e574742e37206c52488b9c27c6120425de705c5f054acc2764f8942d1d005c5514bb2c2b5953642f4010000',
'e6a687c34120264546f67a42381f84c3e5a02645237b9542bc6474c3039e254594388f4260d565c3ef1f2745f0c7af42f2327dc343e0254509999142f4010000',
'd25e7dc386bd21453aa37842aa0276c33e1c2245a7288c42da2c83c3d8a12045f2c16142c8076dc3904821454b999742681b80c34eb31f45980c8142f4010000',
'29b95ac4b71e1045c2b61f433d0759c48f7a1045146f294356f679c44b4e0d45f0a72842c69370c4ef4e1245f6573543365562c405b1104579b82343f4010000'
)
# Resolve relative to executable directory, not executable itself.
$output = Join-Path (Split-Path $p.MainModule.FileName) 'cleo\SA_Navigator\jump.ini'
if (!(Test-Path (Split-Path $output))) { throw 'Install CLEO folder first' }
Remove-Item $output -ErrorAction SilentlyContinue
while (!$p.HasExited) {
 try { [JumpProbe]::Run($p.Id, [string[]]$patterns, $output, $log) } catch { Add-Content -Path $log -Value ("Rescan: " + $_.Exception.Message) } finally { Remove-Item $output -ErrorAction SilentlyContinue }
 if (!$p.HasExited) { Start-Sleep -Seconds 2 }
}

} catch { $msg = ($_ | Out-String) + $_.Exception.ToString(); Add-Content -Path $log -Value $msg; Write-Host $msg; exit 1 }
