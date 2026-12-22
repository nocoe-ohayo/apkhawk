# launch drafts — DRAFT, not posted

status: draft only. nothing here has been posted anywhere.
numbers below checked against the repo at v0.33.0. re-check
before actually posting, numbers move fast in this repo lol.

real numbers, no inflation:

- 165 rules, AH001-AH203
- 856 tests, all passing at time of writing
- zero dependencies, python 3.10+, no network, no jvm
- benchmark vs apkleaks in docs/benchmark.md, including where
  apkhawk loses. link it, don't hide it
- frida hooks + logcat correlation generated offline, syntax
  checked in tests, NOT verified on a real device. say that
  out loud in every post. somebody will ask, better we said it
  first

do not claim:

- not a MobSF replacement. first pass, five minutes, obvious
  stuff. MobSF/jadx for deep work
- clean scan != safe app. reference-level dex checks, regex
  secrets, headers-only native checks
- no user count, no star count bragging, no "used by teams"
  unless it's true that day

## before posting checklist

- [ ] clean venv, `pip install apkhawk`, run it on the demo
      apk from examples/, confirm the install command in the
      post actually works that day
- [ ] re-run the demo commands in README, confirm output
      still matches what's quoted
- [ ] record a real terminal demo if posting video. real
      recording only, no screenshot composite
- [ ] check repo issues are open and README links work
- [ ] pick ONE channel first, watch replies, fix what people
      hit, then next channel. not five at once

## Show HN draft

title: Show HN: apkhawk – quick APK/IPA security check, no deps, no JVM

body:

i kept getting handed an apk file and five minutes. MobSF is
great when you want to dig deep, but sometimes i just want to
know what's obviously wrong. so i wrote this.

python, zero dependencies, no network. it parses binary
AndroidManifest.xml itself, checks the signing block, greps
dex/assets for forgotten keys, reads dex id tables for
dangerous api references, parses ELF headers of every .so for
16 KB page-size alignment. ipa side too: Info.plist, ATS,
provisioning profile, Mach-O flags.

165 rules, every finding has severity + evidence + fix.
new bit: it generates frida hooks from the findings (only the
apis the evidence named) and maps a logcat capture back to
rules, observed vs static-only vs runtime-only. generated
offline, not verified on a real device yet, saying that
plainly.

honest limits in the readme. clean run means nothing obvious,
not safe. benchmark against apkleaks is in the repo including
where i lose.

## r/netsec / r/ReverseEngineering draft

different angle, lead with the dynamic bridge:

static scan says dex references Runtime.exec. doesn't say it
ever runs. apkhawk now generates frida hooks from its own
findings — only the apis the evidence named, weak-crypto and
content:// hooks filtered so they only log when the bad
argument actually shows up. then `apkhawk logcat` takes a
capture and splits findings into observed / static-only /
runtime-only. runtime-only is the interesting pile, that's
reflection/native/packed code waving at you.

the scanner itself: zero-dep python apk/ipa checker, binary
axml parser written from scratch, 165 rules, sarif output for
ci. not a MobSF replacement, it's the five-minute first pass.

caveat up front: hooks are generated + syntax-checked, not
device-verified yet. if you run them on a real phone and
something breaks, issue with the log would help a lot.

## X thread draft

1. handed an apk, got five minutes, don't want to spin up
   MobSF. that's why apkhawk exists. zero deps, no jvm, just
   python looking for the obvious stuff
2. binary manifest parsing, signing certs, dex api refs,
   16 KB page alignment, ipa side too. 165 rules, evidence
   and fix on every finding
3. new: frida hooks generated from the findings. only apis
   the evidence named. logcat capture mapped back to rules,
   observed vs static-only vs runtime-only
4. honest bit: hooks not device-verified yet. clean scan
   means nothing obvious, not safe. benchmark vs apkleaks
   in repo, including where i lose
5. repo link + demo gif/video (real recording)

## reply templates, keep short

false positive:
> thanks, that's a real one. can you paste the manifest/dex
> bit that triggered it? i'll add a test with it.

"why not just use MobSF":
> use it, it's better for deep work. this is for the apk file
> + five minutes case, and ci where you want sarif in seconds
> with no jvm.

"does clean mean safe":
> no. nothing obvious found. reference-level checks, read
> the limits section before trusting it with anything real.

"frida hook didn't fire":
> could be dead code, could be my hook. log from the script
> startup (hooked/skip lines) would tell us which. issue
> welcome.
