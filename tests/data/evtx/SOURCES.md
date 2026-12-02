# EVTX test files

Two small, unmodified Windows event logs used by `tests/test_evtx_native.py` to
exercise native `.evtx` reading. They contain only account-management events
(no command lines).

| File | Source path in mdecrevoisier/EVTX-to-MITRE-Attack @ `4748560` | SHA-256 |
| --- | --- | --- |
| `local_user_created.evtx` | `TA0003-Persistence/T1136-Create account/ID4720-Local user created.evtx` | `72bcb609fd38db07ca8e7add09caf26ebfef806ecd433230e5723960948dbab3` |
| `local_admin_add.evtx` | `TA0003-Persistence/T1098.xxx-Account manipulation/ID4732-User added to local admin groups.evtx` | `0d546fc62fb7fa69d9038c58ecff31eb65d3399dcfe955620cc42cb062e13f4a` |

License: CC0-1.0 (public domain dedication), which permits redistribution.
