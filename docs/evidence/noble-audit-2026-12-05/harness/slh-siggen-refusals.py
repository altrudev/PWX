"""Predict, from NIST's SLH-DSA sigGen vector metadata alone, how many pre-hash cases the library
must refuse (hash collision strength below the parameter set's security level).
In the all-sets run (results/vectors-slh-sign.txt, old harness that counted every refusal as a
failure) the failure count was 152. If the prediction is also 152, every failure is a policy
refusal and there are no wrong signatures. Usage: slh-siggen-refusals.py <ACVP json-files dir>"""
import json, sys
OUT = {'SHA2-224': 28, 'SHA2-256': 32, 'SHA2-384': 48, 'SHA2-512': 64, 'SHA2-512/224': 28,
       'SHA2-512/256': 32, 'SHA3-224': 28, 'SHA3-256': 32, 'SHA3-384': 48, 'SHA3-512': 64,
       'SHAKE-128': 32, 'SHAKE-256': 64}
j = json.load(open(sys.argv[1] + '/SLH-DSA-sigGen-FIPS205/internalProjection.json'))
pred, pure, per = 0, 0, {}
for g in j['testGroups']:
    lvl = int(g['parameterSet'].split('-')[-1][:3])
    for t in g['tests']:
        if g['preHash'] != 'preHash':
            pure += 1
        elif OUT[t['hashAlg']] * 8 // 2 < lvl:
            pred += 1
            per[g['parameterSet']] = per.get(g['parameterSet'], 0) + 1
print('non-pre-hash cases:', pure, ' predicted policy refusals:', pred)
print(dict(sorted(per.items())))
