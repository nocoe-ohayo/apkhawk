# apkhawk vs apkleaks, actually run

i kept saying "no jadx, no jvm, fast". ok prove it. so i ran
apkleaks for real, same machine, same files.

2026-12-22. apkhawk 0.5.0, apkleaks 2.6.3, jadx 1.5.1,
temurin jre 21.0.13.1, python 3.12.3. amd epyc box, 4 cpu visible.
median of 5 runs, fresh process every run, default scan both sides.

samples are synthetic. built by `scripts/bench_vs_apkleaks.py`
from the test fixture builders, no real apk, no real secret.
planted stuff is `NOTREAL` repeated, the aws docs example key,
203.0.113.7, example.com. that kind of fake.

- clean.apk, 1,277 bytes. boring manifest, one https endpoint,
  `YOUR_API_KEY` placeholder in config.
- sketchy.apk, 2,738 bytes. debuggable, cleartext, exported
  provider/service/deep link, old sdk, bad network config,
  19 planted secret/endpoint lines in assets/config.txt,
  telegram-shaped token + http endpoint in dex, and dex refs to
  Runtime.exec, DexClassLoader, WebView bridge, DES, tls proceed,
  getDeviceId, readObject.
- big.apk, 16,942,227 bytes. 5,000 defined classes, 20,000 dex
  strings, 200 asset text files with a quoted https endpoint each,
  one 16 MiB random-ish asset blob.

## time

| sample | apkhawk | apkleaks |
|---|---|---|
| clean | 0.074s | 2.309s |
| sketchy | 0.088s | 3.410s |
| big | 3.189s | 3.586s |

small apk is not close. apkleaks pays jvm + jadx startup every
time, that's just what it is. apkhawk is done before jadx even
warms up lol.

big is close and i almost lose it. the 16 MiB blob is the whole
story: secret regexes over random bytes. `--no-secrets` on big
is ~0.15s. and `--endpoints` is a second pass, that took big to
~5.0s in a separate check, slower than apkleaks. so endpoints
inventory on a fat apk costs real time. noted, not hiding it.

## what got found, sketchy

apkhawk: 33 findings, score 0. 12 manifest, 12 secret/http,
2 network config, 7 dex api (AH090-AH096 all fired).
apkleaks: 16 categories, 16 matches. aws key counted twice,
two patterns hit the same line.

of the 19 planted lines:

- apkleaks got 15. missed github `ghp_` token (no pattern for
  that shape), the slack token (mine is loose `xoxb-NOTREAL...`,
  their pattern wants the strict digit groups), `Authorization:
  Bearer ...` (pattern is lowercase `bearer`, capital B slipped
  past, funny), and the plain https url (LinkFinder wants quotes
  around it, config.txt had none).
- apkhawk got 10 as findings. with `--endpoints` it also lists
  the firebase url, s3 url, plain https, the ip, and the
  password url with password redacted. that's 15 too, different
  15. missed: bearer header, facebook token, mailto, mac address.
  no patterns for those, apkleaks has them.
- password-in-url got no AH059 finding. host is api.example.com
  and i veto example hosts on purpose. on a real host it fires,
  here it honestly didn't. same story for the meta-data
  `app_secret=EXAMPLE_NOT_REAL_...`, dummy filter ate it.
  placeholder suppression cuts both ways.
- dex-only telegram token: apkhawk found it, apkleaks has no
  telegram pattern. caveat tho, my dex has no code, strings are
  unreferenced, jadx drops those. in a real app a const-string
  would show up in decompiled java. the pattern gap is real,
  the location gap is partly my fixture.

clean: apkhawk 0 findings, score 100, 1 endpoint listed.
apkleaks 1 LinkFinder match, the quoted https url. that's
inventory, not an alarm. neither tool cried wolf. good.

big: apkhawk 0 findings, 201 endpoints (200 asset urls + dex
one). apkleaks LinkFinder 200, the quoted asset urls. dex
strings unreferenced again, see caveat above. real code strings
would give jadx more to chew on.

## size / deps

apkhawk wheel is 93,117 bytes. installed package ~0.54 MiB.
zero dependencies, python 3.10+ and that's it.

apkleaks python side (apkleaks, pyaxmlparser, lxml, asn1crypto,
click) is ~14 MiB installed here. then jadx is ~121 MiB, and if
you don't already have java, the jre i used is ~158 MiB.
already got java + jadx on the box? then that cost is sunk,
fair enough. fresh ci runner, you pay all of it.

## where apkhawk just loses

- no decompile. apkleaks hands you java you can read. apkhawk
  tells you dex references Runtime.exec, not what it runs.
  different job.
- bearer / facebook / mailto / mac patterns don't exist here.
- fat binary asset + secret scan = seconds. see big.
- `--endpoints` on big is slower than apkleaks full run.

bench also found two apkhawk bugs, both fixed in 0.5.0:
endpoint regex swallowed the next dex string into the url path,
and random blob bytes invented garbage endpoints like
`ezyh.pp/<junk>`. tests added for both.

rerun it yourself:

```bash
PATH=/path/to/jre/bin:/path/to/jadx/bin:$PATH \
PYTHONPATH=src python3 scripts/bench_vs_apkleaks.py \
  --apkleaks /path/to/apkleaks --runs 5
```

your numbers will move. the shape probably won't.
