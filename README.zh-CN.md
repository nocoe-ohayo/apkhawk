[English](README.md) | 简体中文

```
$ PYTHONPATH=src python3 -m apkhawk examples/sketchy-manifest.xml
APKHawk scan: examples/sketchy-manifest.xml
  package : com.example.quicktorch  version 3.2.1_fix2 (214)
  sdk     : min 21 / target 29
  score   : 0/100 (F)   critical=1  high=4  medium=10  low=1  info=1

[CRITICAL] AH001 App is debuggable
           ...
```

上面这个 manifest 在 examples/ 里。编的手电筒 app，
从 2023 年就没人收拾过，debuggable 的 TODO 注释都在。
它得了 0 分。该。666

同一个 app，ios 版。也是 0：

```
$ python3 examples/make_sketchy_ipa.py && apkhawk sketchy.ipa
  score   : 0/100 (F)   critical=0  high=5  medium=4  low=3  info=1
[HIGH    ] AH100 ATS disabled (arbitrary loads allowed)
[HIGH    ] AH103 App is debuggable (get-task-allow)
[HIGH    ] AH109 No code signature in bundle
[HIGH    ] AH112 Key material in bundle: signing.p12
... 二进制里的 aws key、过期的 dev profile、文件共享开着 ...
```

同一个 app 做成真 apk。有人把 targetSdk 升到 35，
.so 还是 2023 年编的。16 KB 页大小说不行：

```
$ python3 examples/make_sketchy_apk.py && apkhawk sketchy.apk
  score   : 0/100 (F)   critical=1  high=6  medium=11  low=1  info=1
[HIGH    ] AH113 Native library not 16 KB page-size aligned: libtorch.so
[HIGH    ] AH114 Stored native library not 16 KB aligned in the APK: libtorch.so
[MEDIUM  ] AH116 Native library with executable stack / W+X mapping: libtorch.so
[MEDIUM  ] AH117 Native library without RELRO: libtorch.so
```

# apkhawk

快速看一眼 apk 或 ipa。它明显有什么毛病。就这些。

![scan](docs/apkhawk-scan.png)

python 3.10+。没依赖。不联网。没 jvm、没 jadx、没 web ui。
MobSF 想深挖的时候很好。有时候我手里就一个 apk 文件和
五分钟 bro。所以这东西存在。

它自己解析二进制 AndroidManifest.xml。真 AXML，不是 apktool
的输出。也查签名块。grep dex/assets 里人忘在里面的 key。
解析 dex id 表，看代码引用了哪些危险 api。还解析每个 .so 的
ELF program header，查 16 KB 页大小对齐，因为那个会在
上传的时候咬人。

ipa 那边一个思路：解析 Info.plist（二进制的也行，plistlib 是
标准库所以还是零依赖）、ATS 例外、provisioning profile 和
里面的 entitlements、Mach-O 头标志，然后对整个 bundle 做
同样的密钥 grep。

169 条规则。id 从 AH001 到 AH207。每条 finding 有严重程度、
证据、修法。0-100 分只是用来排序。干净的意思是「没明显的」。
不是「安全」。记住这点。

## 安装

```bash
pip install apkhawk
apkhawk app.apk
apkhawk app.ipa
```

上 PyPI 了。仓库版本在发版之间可能比 pypi 新，
想要跟这份代码一模一样的：

```bash
git clone https://github.com/nocoe-ohayo/apkhawk
cd apkhawk
pip install .
```

不装也行：`PYTHONPATH=src python3 -m apkhawk app.apk`

裸 AndroidManifest.xml 也行。纯 xml 还是从 apk 里抠的二进制
的，它自己闻。改了名的 .ipa（里面有 Payload/*.app 的 zip）
也闻得出来。

## 它查什么

- 标志：debuggable、testOnly、allowBackup（没设默认 true，
  那个坑也算）、明文传输、旧版外部存储
- 没签名权限守着的导出 activity/service/receiver/provider。
  launcher activity 不报，它本来就该导出。BOOT_COMPLETED
  这种受保护广播也不报，只有系统能发
- 深链 AH033：browsable 的 https filter 没 autoVerify 是
  medium，哪个 app 都能抢你的 host 跟你抢链接。http 带
  autoVerify 照样报，app links 在 http 上验不过。自定义
  scheme（quicktorch://）是 low，同样的抢法，半径小点。
  按 filter 配对，VIEW 在一个 filter、BROWSABLE 在另一个，
  不会拼成一条假深链
- 权限：装包、悬浮窗、无障碍/设备管理员/通知监听服务、
  危险权限堆积、READ_SMS + INTERNET 这种组合
- protectionLevel=normal 的自定义权限在守你的东西
- 能力组合 AH024：悬浮窗 + 无障碍/通知监听服务是 high，银行木马
  就长这样（在真 app 上面画假登录、读屏、吃 OTP）。枚举全部包 +
  装包是 dropper 形状。读+收+发短信是整个短信通道。只有一件
  不算组合，bind 权限没带对应 intent action 不算，禁用的服务不算
- 任务劫持 AH034：导出的 activity，launchMode singleTask/
  singleInstance 且 taskAffinity 为空或指向别的包，或者
  allowTaskReparenting=true。launcher 的 singleTask 带默认
  affinity 很正常，不报。签名权限守着的豁免
- 前台服务 AH035：targetSdk 34+ 的 service 声明了
  foregroundServiceType，但对应的 FOREGROUND_SERVICE_<type>
  权限没给。manifest 编得过，android 14 上 startForeground
  直接抛，这个坑最阴。axml 的 bitmask 和 camera|microphone
  字符串都读。specialUse 还要 subtype 的 <property>。
  targetSdk 33 同样写法合法，不评
- sharedUserId AH008：早废弃了，同签名 app 共享进程和私有数据，
  之后想删还会断更新。sharedUserMaxSdkVersion 退出上限是 low，
  上限低于 minSdk 永远不生效就不报。persistent=true 也是 low
- fileprovider 路径 AH120，文件真打开了：root-path
  path="." high（整个文件系统可授权），root-path 子目录和
  external-path "." medium，files/cache-path "." low，
  "../" 走出命名 base 是 medium。 scoped 子目录没事，
  没被引用的 paths 样例不查，引用的文件缺失是 AH080。
  json 元数据 file_provider_paths
- 出厂 dev 表面 AH121/AH122：<profileable shell="true">
  medium，不 debuggable 也能被 shell profile，shell=false
  没事。出厂 apk 里带 <instrumentation> low，指向别的包
  medium，还得 adb 才能跑，是卫生问题不是远程洞
- 签名级权限申请 AH123：uses-permission 里写
  INSTALL_PACKAGES / READ_LOGS / BIND_*，第三方永远拿不到，
  要么系统版要么复制粘贴。REQUEST_ 版本拿得到，不算这条。
  usage access + write-settings 特殊权限现在也算了
- 组件坑 AH127-AH130：有 intent-filter 但没写
  android:exported、targetSdk 31+ 是 AH127 medium，android 12+
  直接拒绝安装，不是隐式导出。receiver 用 android:priority
  抢 SMS / 外拨电话广播是 AH128，999 那种偷 OTP 的形状 medium，
  小 priority low，priority 0 没事，exported=false 照样算，系统
  广播照送。provider 路径规则 AH129：grant-uri-permission 覆盖
  整个 provider（pathPrefix="/" 或没写路径）medium，scoped
  前缀没事，grant 关着是死的。provider 本身签名守卫但
  path-permission 用弱权限重开一条路径 medium，没守卫的
  provider 是 AH030 的事不重复报。死存储权限 AH130 low：
  WRITE_EXTERNAL_STORAGE targetSdk 30+ 就死了，READ 33+ 死，
  没写 maxSdkVersion 上限就是平台根本不理它、存储代码没迁移。
  上限卡在截止线下面没事，那才是对的写法
- 写了却不生效的声明 AH140-AH143：autoVerify=true 但 filter
  缺 VIEW/DEFAULT/BROWSABLE/https/host 是 AH140，验证根本
  不会跑，https+browsable 那种 medium，因为它看起来已验证，
  http/自定义 scheme 是 AH033 的事不重复报。死的 <data>
  AH141：host/port/path 没 scheme，或 port/path 没 host，
  android 直接忽略这个限制，browsable 的 medium。scheme 在
  一个 <data>、host 在同 filter 的兄弟元素里会合并，没事。
  只有 mimeType 没事。两个 provider 抢同一个 authority
  AH142 medium，分号列表逐个算，同一个 provider 写两遍
  没事。activity-alias 的 targetActivity 指向没声明的
  activity AH143 medium，target 被禁用 low，相对的 .Main
  按包名解析没事
- 以后才咬人的声明 AH156-AH159：同一个组件类声明两遍都
  启用 AH156 medium，.Main 和全限定名是同一个类，禁用
  那份是故意覆盖，没事。installLocation=preferExternal
  AH157 low，axml 枚举 int 也读，auto/internalOnly 没事。
  defaultToDeviceProtectedStorage=true AH158 medium，默认
  存储首次解锁前就能读，正常写法写的 token 也落那。
  preserveLegacyExternalStorage AH159 low，AH006 那个
  安静的兄弟，minSdk 31+ 平台不看它所以没事，死了不危险
- 锁屏 / 解锁前表面 AH164-AH167：导出的
  showWhenLocked/turnScreenOn activity AH164 medium，任何
  app 都能把它召唤到锁屏上面，自己闹钟 exported=false
  没事，签名守卫没事，31 以下隐式导出也算。
  directBootAware + 导出 AH165 medium，首次解锁前就能
  够到，application 级会继承，组件明确关掉没事，
  不导出的开机形状没事。<permission-tree> AH166，
  app 能在那个前缀下运行时动态加权限，自己包名 low，
  别人前缀 medium。不可能的 sdk 窗口 AH167 medium，
  maxSdk 或 targetSdk 低于 minSdk，相等钉住没事
- 可见性 / 捕获 AH188-AH191：forceQueryable=true AH188，
  application 级 medium 组件 low，哪个 app 都能找到你读
  版本，包可见性直接 opt-out。allowAudioPlaybackCapture
  =true AH189 low，只报明确写的，没写 targetSdk 29+ 本来
  就允许捕获，报了全是噪音，捕获方还要 RECORD_AUDIO +
  投屏确认。宽 <queries> AH190：MAIN+LAUNCHER medium，
  能看见所有可启动 app。browsable https 没 host low，
  有 host 没事，点名包名没事。导出 provider 还
  multiprocess=true AH191 medium，实例能在 client 进程
  里跑，进程内检查在那儿不算数。不导出没事
- 网络配置 AH070-AH075，现在深查：按 scope 报明文（证据里写
  域名，只放 loopback 是 low）、信任用户 CA、pin-set 过期 /
  30 天内到期 / expiration 读不懂（pin 过期 app 不会坏，
  pinning 静默停掉，这个坑最阴）、pin-set 坏了或空的、只有一个
  pin 没备份、overridePins=true 的 trust anchor 绕过 pinning
  （user CA 那种是 high）、打包的 @raw CA 报 low 点名、pin-set
  放 base-config 或 trust-anchors 放 config 外面 android 根本
  不看、domain-config 没 domain、通配符/带 scheme 的 domain
  条目按写法匹配不上。debug-overrides 不报，那是开发配置。
  只看 manifest 真引用的那个，res/xml 里没用的示例不生效
  不报。json 元数据 network_security 列 scope、pin-set、过期
- backup 规则 AH076-AH079，现在真打开文件了（以前只有 AH003
  说声明了个文件）：解析 fullBackupContent +
  dataExtractionRules，cloud-backup / device-transfer / 旧版
  分开评级（cloud 包含敏感数据是 high，auth.db、token.xml、
  整个 sharedpref 域这种），能覆盖的 exclude 会压掉，只
  exclude 一个文件盖不住整个域，notes.txt 这种无聊 include
  不报。DER 缺 cloud 或 device-transfer section 是 AH079，
  缺的那个渠道走平台默认。include/exclude 写了不存在的
  domain 是 AH079 low，那行啥也不干。AH077 时代缺口：只有
  fullBackupContent + targetSdk 31+（12+ 的 extraction 不看
  旧文件），或只有 dataExtractionRules + minSdk 低于 31。
  AH078 fullBackupContent=true 全备份、restoreAnyVersion、
  cloud backup 关掉加密能力检查。allowBackup=false 时规则
  不生效，不评。引用的规则文件找不到是 AH080，不沉默。
  json 元数据 backup_rules 列 section + 敏感 include
- 签名 AH060-AH066，现在真解析证书了（自己写的 DER 读取器，
  零依赖）：debug 证书（看 subject CN，不再满文件搜子串）、
  只有 v1、没有签名材料、证书过期 / 还没生效 / 90 天内到期
  AH063、弱签名摘要 MD5/SHA-1 AH064（PSS 不带参数默认 SHA-1，
  这个坑也算）、小密钥 RSA/DSA 低于 2048 或 EC 低于 P-224
  AH065、v1 和 v2 签名者证书不一致 AH066（块是拼的；v3 轮换
  lineage 豁免，PKCS#7 里的链证书不会被当成签名者）。PKCS#7
  里一张证书都没有就是没签名。证书深解析不了是 AH080，
  不沉默。json 元数据 signing.certificates 列 subject、issuer、
  有效期、算法、密钥大小、sha256 指纹
- dex/assets/manifest meta-data 里的密钥：AWS、Google/Firebase、
  Slack、GitHub（包括 fine-grained PAT）、私钥块、Stripe
  secret key、Telegram bot token，还有一堆 token 形状。
  证据打码，只留前 4 个字符。Stripe 的 `pk_` publishable
  不报，那个本来就该发。YOUR_API_KEY 这种占位符不会把
  同文件后面真 key 藏住
- dex api 引用 AH090-AH099 + AH119：Runtime.exec / ProcessBuilder、
  DexClassLoader 一家、WebView addJavascriptInterface、
  弱加密 DES/RC4/AES-ECB/MD5/SHA-1/HmacMD5/PBE、SslErrorHandler.proceed
  和自制 TrustManager 这种 TLS 捷径、设备 id api（IMEI、
  序列号、MAC……）、ObjectInputStream.readObject。WebView 深查
  AH097：setWebContentsDebuggingEnabled / setSavePassword /
  setSaveFormData / 第三方 cookie 是 low（布尔参数看不见，
  传 false 是加固，finding 里会写明），setMixedContentMode +
  MIXED_CONTENT_ALWAYS_ALLOW 常量在同一个 dex 是 medium，
  只有一半不报。世界可读存储 AH098：MODE_WORLD_READABLE/
  WRITEABLE 是 medium，公共外部存储目录 low，app 专属外部
  目录没事。发短信 AH099：SmsManager sendTextMessage 一家
  medium，光 getDefault 没事。可变 PendingIntent AH119：
  FLAG_MUTABLE + PendingIntent 工厂在同一个 dex 是 medium，
  光 flag 是 low，FLAG_IMMUTABLE 没事。设备管理员 AH124：
  DevicePolicyManager wipeData/resetPassword medium，
  lockNow/setCameraDisabled low，isAdminActive 只读没事。
  安装代码 AH125：PackageInstaller Session.commit /
  PackageManager.installPackage medium，createSession/abandon
  没事，SharedPreferences 的 commit 不是安装 commit，
  owner 匹配很重要
  偷数据的形状 AH131-AH134 现在也查：剪贴板读 medium / 写
  low AH131（EditText.getText 不是剪贴板，owner 匹配），录屏
  AH132 MediaProjection createVirtualDisplay + 无障碍
  takeScreenshot medium，光 createScreenCaptureIntent low，
  DisplayManager 虚拟屏没事。敏感 content:// uri AH133：
  sms/call_log/contacts/calendar 字符串 + 同一个 dex 里有
  ContentResolver query/insert/update/delete 是 medium，光
  uri 是 low，按 dex 配对，content://media 相册没事，证据只
  写 authority 不带路径 id。用量/通知读取 AH134：
  UsageStatsManager queryUsageStats/queryEvents 和
  NotificationListenerService.getActiveNotifications medium，
  发通知没事
  dex 再挖 AH144-AH147：定位 AH144 requestLocationUpdates
  medium（LocationManager + fused client），一次性
  last-known/current low，普通 plumbing 没事。无障碍注入
  AH145 performGlobalAction / dispatchGesture / 节点
  performAction medium，读树没事。悬浮窗 AH146
  WindowManager.addView + overlay LayoutParams 类型同 dex
  medium，单半边 low，ViewGroup.addView 不是它。账号凭据
  AH147 getPassword/peekAuthToken/getAuthToken medium，
  枚举账号 low，同名别的 owner 没事
  采集形状 AH152-AH155 也查：追踪 id AH152 广告 id /
  app-set id / ANDROID_ID 是 low（常量只认 Settings.Secure，
  app 自己同名常量没事），MediaDrm getPropertyByteArray
  medium，属性名看不见，deviceUniqueId 是坏的那个，vendor
  不是，finding 里写了去确认。采集 AH153
  AudioRecord.startRecording / MediaRecorder.start medium，
  setAudioSource / openCamera low，ProcessBuilder.start 是
  AH090 不是采集。枚举已装包 AH154
  getInstalledPackages/Applications medium，intent 查询
  low，getPackageInfo 查单个包没事。wifi/蓝牙扫描 AH155
  getScanResults medium，周围 BSSID 就是绕个弯的定位，
  connection info / startScan low。只是引用级，看不出是
  绕过形状 AH168-AH171 也查：反射 AH168 setAccessible +
  getDeclared* 同 dex medium，单有 low，只有 getDeclared*
  没事，分开两个 dex 还是 low。vpn AH169
  Builder.establish medium，prepare low。锁屏 AH170
  requestDismissKeyguard / disableKeyguard medium，
  reenable 没事。密钥导出 AH171
  PrivateKey/SecretKey.getEncoded medium，原始密钥字节
  就这么出来了，PublicKey.getEncoded 没事
  root/读屏/藏包/授权 AH192-AH195 也查：精确 su 字符串
  （"/system/bin/su"、"su -c ..."）+ exec 同 dex AH192
  medium，只有 su 字符串 low，root 检测探针就长这样，
  长单词里带 su 子串没事。无障碍读树 AH193 medium
  getRootInActiveWindow / findAccessibilityNodeInfos*，
  AH145 是注入那半，这个是读那半。藏包/禁用 AH194：
  setComponentEnabledSetting low，藏自己图标形状，换
  alias 图标也这么干。禁用/删别人包 medium。
  grantUriPermission AH195 + 写 flag 同 dex medium，
  单有授权 low，单有 flag 没事，配对按 dex 不是调用点
  配对形状 AH200-AH203 也查，一半单独出现都是正常代码：
  "SHA1PRNG" 字符串 + SecureRandom.getInstance 同 dex
  AH200 medium，单 setSeed low，普通 Random 没事。zip
  entry 读取 + 写文件 sink 同 dex AH201 medium，zip-slip
  形状，单读 entry low，单写文件没事，小心写的解压器
  长得一样，finding 里会说去看路径拼接。WebView
  loadUrl + 读 intent extra/data 同 dex AH202 medium，
  哪个单独出现都没事，url 也可能还是写死的常量，不装
  数据流。监听通话状态 + 录音器启动同 dex AH203
  medium，通话录音形状，单监听 low，单录音是 AH153，
  音频源参数看不见
  更多配对形状 AH204-AH207，同个套路：parcelable/
  serializable intent extra 读取 + startActivity/
  startService/sendBroadcast 同 dex AH204 medium，intent
  转发形状，哪个单独出现都没事，string extra 不是这条。
  EditText.getText + SharedPreferences putString 同 dex
  AH205 medium，输入的密码进明文 prefs 形状，同 dex 有
  EncryptedSharedPreferences/MasterKey 就降 low，搜索框 +
  主题名长一样，finding 里会说。DownloadManager.enqueue
  + addRequestHeader（带凭据下载）或公共目录目的地同 dex
  AH206 medium，单 enqueue low，单 header 没事。
  BiometricPrompt.authenticate 同 dex 没建 CryptoObject
  AH207 medium，成功只是 app 检查的 boolean，hook 回调就
  跳过指纹。有 CryptoObject 没事。这条是缺席形状，
  crypto 建在别的 dex 照样报，detail 里会说
  用户点的还是后台偷偷跑，不装
  它解析每个 .dex 的 string_ids/type_ids/field_ids/method_ids，
  assets 里的载荷也算。owner+name 匹配，子类 owner 通过
  类层次解析，所以 MyWebView 的 bridge 也算。
  一个光写着 "exec" 的字符串不会触发
- 16 KB 页大小 AH113-AH115：apk 里每个 .so，ELF program
  header 我自己解析，32/64 位 LE/BE 都行。64 位 PT_LOAD 的
  p_align 低于 16384 是 AH113。stored 未压缩的 .so 还要数据
  在 zip 里的偏移 16 KB 对齐，那是 AH114，从 zip local header
  读，所以 zipalign 填充算得对。extractNativeLibs=true 跳过
  偏移那部分，反正安装时会解压。32 位库故意跳过，16 KB
  设备只有 64 位，要求不适用于它们。位数从 ELF 头读，
  不看文件夹名。解析不了的 .so 是 AH115 info，不沉默。
  targetSdk 35+ 是 high，更旧是 medium，Play 的要求在 35 咬人。
  json 元数据 page_size_16k 说 checked/skipped/ready，
  ready 只有每个 64 位库真查过且过了才 true
- native 硬化 AH116-AH118，同一套 phdr，32 位库也查
  （可执行栈不看位数）：PT_GNU_STACK 可执行或者干脆没有
  GNU_STACK、W+X 的 PT_LOAD（这个是 high）、没有
  PT_GNU_RELRO 所以 GOT 一直可写、e_type 不是 ET_DYN 所以
  这个库没 ASLR。dynamic section 现在真读了 AH135-AH137：
  DT_TEXTREL 文本重定位 medium，有 RELRO 段但没 DT_BIND_NOW
  是 partial RELRO low AH136，.dynsym 完整读完且没导入
  __stack_chk_fail 是没 canary low AH137。DT_NEEDED/RPATH
  字符串也解了 AH148：相对/空（=cwd）/共享存储的搜索路径
  medium，依赖按相对路径加载 medium，$ORIGIN 和绝对系统
  路径没事。无界 libc 导入 AH149 gets medium，
  strcpy/strcat/sprintf low，_chk 变体没事。表在 8 MiB
  读取前缀之外就是没查到，不下否定结论。json 元数据
  native_hardening 列哪个库触发了什么。再深一层
  AH184-AH187：PT_GNU_PROPERTY note 在但 BTI/PAC（arm64）
  或 IBT/SHSTK（x86_64）位缺失 AH184 low，没 property 段
  不报，旧工具链不评。重定位表真读（RELA/REL/JMPREL），
  目标落在可执行 PT_LOAD 里 AH185 medium，loader 要把
  代码页改可写才能打补丁，正常 .data.rel.ro/.got 目标
  没事。BIND_NOW + RELRO 但 DT_PLTGOT 在 RELRO 段外
  AH186 medium，纸面 full RELRO，GOT 照样可写。PT_LOAD
  几何坏了 AH187 medium：filesz > memsz、offset+filesz
  超 EOF、vaddr+memsz 回绕、vaddr/offset 对 p_align 不
  同余。dynsym 还分 defined/undefined，自己定义 strcpy
  的库不再算导入
- resources.arsc AH176-AH179 现在真解析，package/type/config
  chunk 一路读到 value。@7f0d0001 解析到确切 res/xml 文件，
  按 config 分，没被引用的样本配置不再被当成活的来评。
  同一个被引用配置按 locale/sdk 指向不同文件是 AH176
  medium，每个变体都扫，干净的默认版盖不住 fr 版。数字 id
  解析到空 AH177 medium，作者以为发了的配置根本没生效。
  文件资源路径逃出 res/（../、绝对路径、assets/）AH178
  medium，aapt 不写这种，表被人手改过。package id 声明
  两次 / 0x7f 名字 != manifest 包名 AH179。没 arsc 保持旧的
  候选全扫，arsc 读不了 AH080 不装没事。json 元数据
  resources 列 package + 解析结果
- 内嵌载荷 AH139：嵌套 .apk / 非 classes 的 .dex / assets
  里的 jar 是 medium，lib/<abi>/ 外面的 .so 是 low。manifest
  没声明的代码，dropper/插件形状。正常 classes.dex + lib
  布局没事。json 元数据 embedded_payloads
- 旧 minSdk/targetSdk 和它们留着的旧行为
- 扫描撞到解压预算，那就是 AH080 finding。
  部分扫描永远不装干净

ipa 检查 AH100-AH112，app extension 现在也查了：每个
PlugIns/*.appex（还有 Watch app）走同一套 plist 规则，
外加自己的 _CodeSignature 和 Mach-O PIE。ATS 关着的
extension 以前直接溜过去，主 app 干不干净都一样。
finding 标题会写是哪个 extension。extension 的 plist
坏了是 AH080，不拖垮整包扫描：

- ATS：NSAllowsArbitraryLoads、web-content/media/local-networking
  变体、逐域名 http 例外、弱 TLS 下限 / 没前向保密的例外
- bundle 里嵌的 provisioning profile（app store 版没有）、
  过期 profile、设备 UDID 数、里面的 entitlements：
  get-task-allow 可调试、aps-environment development
- 没有 _CodeSignature、executable 不是 PIE（没 ASLR，fat
  binary 每个 slice 分开查）、MinimumOSVersion 太旧
- UIFileSharingEnabled 文档暴露、谁都能抢的自定义 URL scheme、
  隐私 usage key 清单
- bundle 里的 key 文件：.p12/.pfx、.key、.pem
- 隐私清单 AH126：PrivacyInfo.xcprivacy 真读了，主 app +
  frameworks + extensions。NSPrivacyTracking=true 且没有
  NSUserTrackingUsageDescription 给 ATT 弹窗是 medium，
  有字符串 low，tracking 域名会点名。敏感收集类型
  （精确位置、健康、支付……）linked 或 tracked 是 low。
  没有隐私清单不报，只有部分 app/sdk 必须带，离线判断不了。
  坏了是 AH080。json 元数据 privacy_manifests
- 后台模式 AH138：UIBackgroundModes location/audio 是
  medium，voip/bluetooth/processing 是 low，fetch + remote-
  notification 没事。息屏还在感知，隐私标签里解释清楚
- profile 发错 app AH150：主 app 内嵌 profile 的
  application-identifier 包名部分 != CFBundleIdentifier
  medium，通配 TEAM.* / TEAM.com.example.* 没事，extension
  的 profile 不比，它本来就写 extension 的包名。空的隐私
  usage description AH151 low，key 在但字符串是空的，弹窗
  显示空白理由，清单 AH107 照样列它
- mach-o load command AH160/AH161 现在真读，不只 header：
  MH_ALLOW_STACK_EXECUTION AH160 medium 按 slice，xcode
  正常构建不设这个。LC_RPATH + dylib 路径 AH161 相对/
  tmp/共享存储 medium，绝对非系统 low，@rpath 和
  @executable_path/Frameworks 没事，extension 爬
  ../../Frameworks 也没事，那个正常。强 entitlement
  AH162 critical-alerts / family-controls / vpn /
  packet-tunnel / 通配 keychain medium，正常 TEAM.bundle
  keychain 组没事。只有带 profile 的构建看得见，app
  store ipa 没 profile，那边没报证明不了啥。zip entry
  穿越名 AH163 medium，apk 和 ipa 都查，../ 段 / 开头
  斜杠 / 盘符 / ..\\ 形状，foo..bar 文件名没事
- 来源 / 隐私表面 AH172-AH175：cryptid=0 AH172 low，
  明确没加密，开发包或解密重打包，cryptid=1 和没有
  加密命令都没事。常开定位 key AH173 medium，只有
  WhenInUse 没事。宽文档类型 AH174 low，
  public.data/item/content 声称啥文件都能开，具体 UTI
  没事。查询 scheme AH175 low，探 cydia/社交/支付
  scheme 或 10 个以上列表就是已装 app 指纹，一个合作
  方没事
- mach-o 再深一层 AH180-AH183：读 segment initprot，W+X 段
  或可写 __TEXT 是 AH180 medium，正常 __TEXT r-x / __DATA
  rw- 没事，maxprot 不评。LC_BUILD_VERSION 平台 AH181：
  ios bundle 里塞 simulator/macos/driverkit 的 slice 是
  medium，ios/watchos/catalyst 没事。代码签名 superblob
  现在真解析，seek 到文件尾那个头窗口永远看不见的 blob：
  ad-hoc CodeDirectory AH182 medium，linker-signed low。
  内嵌 entitlements AH183，内核真正执行的授权，app store
  包也有，没有 profile 盲区：get-task-allow high，强
  entitlement / aps development medium，干净没事。读到
  内嵌版后 profile 那份不再重复计数。DER entitlements
  slot 只记录不解析
- scheme / 局域网 / 模拟器 / 隧道 AH196-AH199：claim 系统
  scheme https/tel/mailto AH196 medium，自定义 scheme 是
  AH106，这个是想截别人链接。宽 Bonjour AH197 low，浏览
  _ssh/_smb/_http 这种基础设施类型或 8+ 个 service，
  摸用户 wifi 里有啥。自己 service 类型没事。模拟器
  元数据 AH198 medium，DTPlatformName / supported
  platforms 写 iphonesimulator，dev 包跑出来了，
  iphoneos/macosx 没事。network extension point AH199
  medium，appex plist 里 packet-tunnel/app-proxy/
  dns-proxy/filter，流量拦截能力，entitlement 看不看得
  见都算。share extension 没事
- 外加对每个 bundle 文件同样的密钥 grep + http endpoint +
  --endpoints。GoogleService-Info.plist 的 key 降到 low，
  跟 google-services.json 一样，它本来就该发

两个额外清单，不影响分数：

```bash
apkhawk app.apk --sdks       # 捆的国产 SDK，cn-sdk-atlas 的 63 个指纹
apkhawk app.apk --endpoints  # dex/assets/配置里的 url/host/ip，url 里的凭据打码
```

--sdks 只对 android，指纹是包名。在 ipa 上它说 skipped，
不装空。--endpoints 两个都行。--sdks 用内嵌的 cn-sdk-atlas
快照，离线能用。装了 cn-sdk-atlas 就用那份更新的数据。
检测来自 dex 包名、lib/*.so 名、meta-data key。光共享
meta-key 只有低置信度。写进合规文档之前先核实。

--endpoints 列表上限 500。1.2.3.4 这种版本串有时候会混成
"ip"。是线索，不是圣旨。

## 输出 / ci

```bash
apkhawk app.apk --format json
apkhawk app.apk --format markdown
apkhawk app.apk --format sarif -o results.sarif
apkhawk app.apk --format html -o report.html
apkhawk app.apk --format github      # ci 日志里 ::error/::warning 标注
apkhawk app.apk --min-severity high   # 只影响显示，分数还是全算
apkhawk app.apk --fail-on high        # high 或更重就 exit 1
apkhawk app.apk --only-rule AH001,AH090 --fail-on high   # 只卡子集
apkhawk app.apk --exclude-rule AH007
apkhawk app.apk --no-secrets
apkhawk app.apk --no-dex
```

github 格式是 workflow command，一条 finding 一个标注，
上限 50，截了摘要会写。不编假 file/line，apk 是二进制
块，security 标签页那个是 sarif。title/detail 都转义，
构造的组件名伪造不了第二行 ::error。

only/exclude-rule 不是显示过滤。分数和 --fail-on 只算
留下的规则，报告写过滤掉几条，json 带 rule_filter。
exclude 赢 only。id 打错 exit 2，only-rule 留下 0 条会
大声警告，不装干净。baseline 在过滤之后写，所以
baseline 文件只含留下的规则。

比两个构建：

```bash
apkhawk diff old.apk new.apk
apkhawk diff old.apk new.apk --format markdown
apkhawk diff old.apk new.apk --fail-on-new high
```

已经有已知 findings，不想 ci 永远红？baseline：

```bash
apkhawk app.apk --write-baseline baseline.json
apkhawk app.apk --baseline baseline.json --fail-on high
```

旧的 `--format json` 报告也能当 baseline 文件。一条 baseline
压一次出现，第二个长得一样的 finding 还会露出来。
别的包名的 baseline 会警告，不沉默。

github action 现成的。它扫描、把 SARIF 传到 code scanning、
然后 --fail-on 触发了就挂 job。先传，不然 finding 永远到不了
Security 标签页。

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4
  # 在这里构建你的 apk
  - uses: nocoe-ohayo/apkhawk@v1
    with:
      apk-path: app/build/outputs/apk/release/app-release.apk
      fail-on: high
      sdks: true
```

inputs：`apk-path`（必填）、`fail-on`、`min-severity`、`format`
（默认 `sarif`）、`output`（默认 `apkhawk.sarif`）、`sdks`、
`endpoints`、`no-secrets`、`no-dex`、`baseline`、`only-rule`、
`exclude-rule`、`upload-sarif`
（默认 `true`）、`python-version`。
outputs：`report-file`、`exit-code`。
fork PR：SARIF 上传跳过，那里的 token 写不了 security events。
扫描出错 exit 2 永远不传旧报告。
想自己传？设 `upload-sarif: false`，然后用
github/codeql-action/upload-sarif@v3，sarif_file: apkhawk.sarif。

当库用：

```python
from apkhawk import scan_path

result = scan_path("app.apk")
print(result.score, result.grade)
for finding in result.findings:
    print(finding.severity, finding.rule_id, finding.title)
```

## 动态，算是吧

静态说 dex 引用了 Runtime.exec。没说它真跑过。
所以按 findings 生成 frida hook：

```bash
apkhawk frida app.apk -o hooks.js
frida -U -f com.example.app -l hooks.js
```

只 hook evidence 真点名的 api。AH090 点了 Runtime.exec，
就 hook 那个，不 hook 整个目录。弱加密 hook getInstance，
但只在 finding 点名的 DES/ECB 之类出现时才记。敏感
content:// uri hook resolver 的几个动词，只记那个
authority。su 字符串 hook exec 的门，只记 su 形状的
命令。debuggable 这种 manifest finding 没 hook，脚本头
会写明，不编目标。

只观察。原调用照跑，返回值透传，异常照抛。参数默认
只记摘要，字符串记长度 + 前 4 个字符，byte[] 只记长度。
命令和 token 不该进共享日志。自己的 app、真需要整串，
`--full-args`。`--all` hook 整个目录，吵，你自己选。
`--rule AH090` 缩小范围。`--stack` 每次命中打 java 调用
栈，吵，但能看出是哪个调用点。AH200-AH207 也进目录了，
SHA1PRNG 的 hook 跟弱加密一样带过滤。同一个方法被两条
规则点名（MediaRecorder.start 是 AH153+AH203）只 hook
一次，标签合并，logcat 能对回两条。不重复打日志。

老实说：脚本是离线生成的，测试里查了语法，没在真机上
验过。ci 里没手机 lol。hook 没触发证明不了什么，调用
可能是死代码，也可能藏在反射/native 后面。你的设备、
你的 frida-server，apkhawk 从不碰设备。只有 android，
ipa 会被拒。

已经有 logcat 抓包了？对回去：

```bash
adb logcat --pid=$(adb shell pidof com.example.app) > capture.log
apkhawk logcat app.apk capture.log
apkhawk logcat app.apk capture.log --format json
```

分三堆。observed：静态 finding + 抓包里有运行时信号。
runtime-only：有信号、没静态 finding，反射/native/加固
代码就长这样，或者抓包不是按 app 抓的、混进了别的进程。
static-only：有 finding、没信号，死代码，或者你就是没点
那个按钮。一份抓包里没有，证明不了什么。manifest/签名/
native 的 finding logcat 两边都看不见，单独列，不叫
static-only。

信号是具体形状，Runtime.exec / DexClassLoader / 平台的
明文被拦消息，那种。一行写着 "executing task" 不算。
上面 frida hook 打的行算数最硬，直接对回它的规则。
报告里的示例行会脱敏，token/password/bearer/jwt 形状
都剥掉。抓包里混了二进制垃圾也能解析，一个坏字节不
杀整份报告。抓包混了别的进程、runtime-only 被污染？
`--pid 4242` 只留那个进程，没 pid 的行也过滤掉并计数，
不悄悄留下。信号行会写首末行号 + 从哪个 pid 看到的。

拿演示 app 跑完整圈。真输出，刚跑的：

```
$ python3 examples/make_dynamic_apk.py
wrote dynamic.apk
$ apkhawk frida dynamic.apk -o hooks.js
apkhawk: 10 hooks; no hook for AH001, AH004, AH020, ...
$ apkhawk logcat dynamic.apk examples/sample-logcat.txt
APKHawk logcat: dynamic.apk
  package : com.example.quicktorch
  lines   : 9 (8 parsed as logcat)

observed (5) — static finding + runtime signal in this capture
  AH004  x1  cleartext blocked by platform
  AH090  x1  command execution
  AH093  x1  frida hook fired
  AH133  x1  sensitive provider uri  L6  pid 4242
      L6 W/QuickTorch: query content://sms/inbox token=<redacted>
  AH192  x1  su execution

runtime-only (1) — ...
  AH154  x1  package enumeration

static-only (4) — ...
  AH001
  AH091
  AH092
  AH099
```

sample-logcat.txt 是手写的合成样本，不是真机抓包。
它只展示解析器长什么样，仅此而已。演示 apk 同理，
只有 dex id 表，android 跑不了它。真 app + 你自己的
设备，才是 frida 那部分干活的地方。

## 它不做什么

- dex 检查是引用级别。它知道 dex 引用了 Runtime.exec。
  不知道够不够得着，不知道它跑什么。没反编译、没调用图、
  没数据流。反射/native/加固代码看不见。校验做得好好的
  导出 activity 照样报。去读它，这正是目的
- 资源引用现在走 resources.arsc 解析，但只读简单 value。
  styleable/bag 的 map entry 只记存在不追，theme attr 链不跟
- 密钥扫描是正则。混淆/拆开的密钥会漏。有时候报测试
  fixture。干净不等于没密钥
- endpoint 提取也是正则。运行时拼的 url 不会露
- 签名检查读证书，不验签名。过期证书在 android 上照样能装，
  所以是 medium 不是 critical。真验证用
  `apksigner verify` / `codesign --verify`
- native 检查只有头和表。p_align + zip 偏移 + phdr 标志 +
  PT_DYNAMIC/.dynsym 名字，就这些。不加载 .so，看不见
  运行时假设 4 KB 页的代码（mmap 长度、mprotect……），
  无界导入只看导入名，小心用的 strcpy 照样 low，小库
  没 canary 可能正常，
  finding 里会写。嵌套 zip/jar 里的 .so 不查。ready=true
  是头对齐了，不保证 app
  真能在 16 KB 设备上跑
- 深链：autoVerify 按声明算。离线工具没法去抓
  assetlinks.json 验它是不是真验得过。声明已验证和
  真验证了是两回事
- nsc/backup：pin 只查形状 + 过期，不知道跟服务器真 key
  对不对得上（离线，没网络）。backup 敏感路径是按名字猜，
  叫 cache.db 的数据库照样报，叫 data.bin 的凭据文件会漏。
  写在代码里的规则（BackupAgent）不读
- ipa：主 app + .appex + Watch app 的 plist 都查。
  framework 在 json 元数据里列了但不逐个扫（它的
  Info.plist 里 ATS 也不生效，主 app 的规则说了算）。
  mach-o 检查是头标志 + load command + segment + 代码签名
  superblob/entitlements，不验哈希，没反汇编，
  framework 二进制不做 mach-o 检查，加密的 app store 二进制
  字符串还是加密的，所以那儿密钥 grep 看得少。
  这是真限制，不是我藏的 bug
- split apk：指 base apk。.aab 会拒，先用 bundletool 抠 base

jadx 之前的第一遍。不是审计。别因为 apkhawk 说 ok
就发银行 app lol

真拿它跟 apkleaks 跑过，数字 + 我输在哪：
docs/benchmark.md。小 apk 0.07-0.09s 对 ~3s，大胖 apk
基本打平。引用我之前先读它。

## 开发

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

883 个测试。它们自己搭二进制 AXML（nsc/backup/fileprovider 配置也算）、
resources.arsc 表、
真 dex fixture、假 ipa（plist + mach-o 头，.appex 也算）、DER 签名证书 / PKCS#7 和合成 ELF .so
（好的、坏的、可执行栈的、畸形的）在临时目录里，
不需要样本二进制。

误报？开 issue 带上触发它的 manifest 片段。那个最有用。

MIT license，看 LICENSE。

我做的别的：[MetaXray](https://github.com/nocoe-ohayo/metaxray)、
[cn-sdk-atlas](https://github.com/nocoe-ohayo/cn-sdk-atlas)（63 个国产 SDK 指纹，
--sdks 用这个）、
[android-vuln-hunter-skills](https://github.com/nocoe-ohayo/android-vuln-hunter-skills)（19 个 agent skill）、
[VulnTriage MCP](https://github.com/nocoe-ohayo/vulntriage-mcp)
