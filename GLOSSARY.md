# Security Test Framework

A security test suite that uses ZAP to find security problems in the RealWorld application and report them, without fixing them.

## Language

**Frontend**:
The RealWorld React application being tested, as a visitor's browser receives it.
_Avoid_: UI, client, web app

**Backend**:
The RealWorld API implementation being tested, together with its database.
_Avoid_: SUT, server, app

**Alert**:
A possible security problem that ZAP reports. It proves nothing until a person has checked it.
_Avoid_: Vulnerability, issue, result

**Finding**:
A security problem in the **Frontend** or the **Backend** that a person has reproduced and explained. Findings are reported, not fixed.
_Avoid_: Bug, vulnerability, alert

**False Alarm**:
An **Alert** that a person has checked and found not to be a security problem, with the reason written down. It can still be an ordinary bug.
_Avoid_: False positive, ignored, suppressed

**Known Alert**:
An **Alert** already listed as belonging to a **Finding** or as a **False Alarm**. Any other **Alert** is new, and needs a person to check it.
_Avoid_: Baseline, accepted, whitelisted
