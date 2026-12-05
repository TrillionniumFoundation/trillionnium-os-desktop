import os,json,subprocess,time,hashlib,fcntl,sys,stat,re,base64
from pathlib import Path
w=Path('/home/qq/work/p4-native-guardian-repair-20261205-handoff/normal-release-cc15097a-r1');s=w/'source'
base='984c31bee28894c990e65cb9485a0c6fc711b661'
changed=["packaging/arch/version.json","runtime/droidloom-applications/src/family_dialer_case.rs","runtime/droidloom-supervisor/src/native_application_ui_telephone.rs"]
expected_before={"runtime/droidloom-applications/src/family_dialer_case.rs":"40cf4b20af87f0fa3bed16d9fffa2c263c5b10edcacabbdb1bf364df6cae9d17","runtime/droidloom-supervisor/src/native_application_ui_telephone.rs":"de21e27f66ec910509b26a0ac1357a38b45531a5e2e93d7ad683ee27f784301c","packaging/arch/version.json":"befc76f90f551a2494c0c885a0297de6caaf775453992c983c1e330ed5578ccc"}
reviewed_after={"runtime/droidloom-applications/src/family_dialer_case.rs":"2ede9f3eb1f5a42fe719e1796e169b638bf033101226f0962e2d4e2f127cb6b0","runtime/droidloom-supervisor/src/native_application_ui_telephone.rs":"3ad97efa86f85f8905dfd29e5e2accc7be596ae43bc18a7b0e7e7f6d95455db3"}
PATCH_B64="ZGlmZiAtLWdpdCBhL3J1bnRpbWUvZHJvaWRsb29tLWFwcGxpY2F0aW9ucy9zcmMvZmFtaWx5X2RpYWxlcl9jYXNlLnJzIGIvcnVudGltZS9kcm9pZGxvb20tYXBwbGljYXRpb25zL3NyYy9mYW1pbHlfZGlhbGVyX2Nhc2UucnMKLS0tIGEvcnVudGltZS9kcm9pZGxvb20tYXBwbGljYXRpb25zL3NyYy9mYW1pbHlfZGlhbGVyX2Nhc2UucnMKKysrIGIvcnVudGltZS9kcm9pZGxvb20tYXBwbGljYXRpb25zL3NyYy9mYW1pbHlfZGlhbGVyX2Nhc2UucnMKQEAgLTIxMyw3ICsyMTMsMTcgQEAKICAgICAgICAgcG9sbF90YXNrX3RyYW5zaXRpb24odHJpcF9lbmQsICJJbkNhbGwiLCB8fCB7CiAgICAgICAgICAgICB0cmlwLnBvbGxfZW50ZXJlZChpbnNwZWN0b3IsIHdpbmRvdy5iZWZvcmUoKSkKICAgICAgICAgfSk/OwotICAgICAgICBsZXQgYWN0aXZlID0gd2luZG93LndhaXRfYWN0aXZlKHRyaXBfZW5kKS5tYXBfZXJyKHxlfCBlLnRvX3N0cmluZygpKT87CisgICAgICAgIHdpbmRvdy53YWl0X2FjdGl2ZSh0cmlwX2VuZCkubWFwX2Vycih8ZXwgZS50b19zdHJpbmcoKSkKKyAgICB9KSgpOworICAgIGxldCBhY3RpdmUgPSBtYXRjaCBvYnNlcnZlZCB7CisgICAgICAgIE9rKHZhbHVlKSA9PiB2YWx1ZSwKKyAgICAgICAgRXJyKGVycm9yKSA9PiB7CisgICAgICAgICAgICBsZXQgb3JpZ2luYWwgPSB0cmlwLmZhaWwoaW5zcGVjdG9yLCBlcnJvcik7CisgICAgICAgICAgICByZXR1cm4gRXJyKGNhbmNlbF90ZWxlcGhvbmUod2luZG93LCBlbmQsIG9yaWdpbmFsKSk7CisgICAgICAgIH0KKyAgICB9OworICAgIC8vIEtlZXAgdGhlIG9yaWdpbmFsIG5vbi1DbG9uZSBBY3RpdmUgYWxpdmUgYWNyb3NzIGEgbGF0ZXIgVUkgZmFpbHVyZS4KKyAgICBsZXQgb2JzZXJ2ZWQgPSAofHwgewogICAgICAgICB0cmlwLmNhcHR1cmVfY29ubmVjdGVkKGluc3BlY3Rvciwgd2luZG93LmJlZm9yZSgpLCAmYWN0aXZlKT87CiAgICAgICAgIHRyaXAuaGFuZ3VwKGluc3BlY3Rvciwgd2luZG93LmJlZm9yZSgpLCAmYWN0aXZlKT87CiAgICAgICAgIGxldCBlbmRlZCA9IHdpbmRvdwpAQCAtMjIyLDEyICsyMzIsMzEgQEAKICAgICAgICAgcG9sbF90YXNrX3RyYW5zaXRpb24odHJpcF9lbmQsICJyZXR1cm4iLCB8fCB7CiAgICAgICAgICAgICB0cmlwLnBvbGxfcmV0dXJuZWQoaW5zcGVjdG9yLCB3aW5kb3cuYmVmb3JlKCksICZhY3RpdmUsICZlbmRlZCkKICAgICAgICAgfSk/OwotICAgICAgICBPazo6PF8sIFN0cmluZz4oKGFjdGl2ZSwgZW5kZWQpKQorICAgICAgICBPazo6PF8sIFN0cmluZz4oZW5kZWQpCiAgICAgfSkoKTsKLSAgICBsZXQgKGFjdGl2ZSwgZW5kZWQpID0gbWF0Y2ggb2JzZXJ2ZWQgeworICAgIGxldCBlbmRlZCA9IG1hdGNoIG9ic2VydmVkIHsKICAgICAgICAgT2sodmFsdWUpID0+IHZhbHVlLAogICAgICAgICBFcnIoZXJyb3IpID0+IHsKLSAgICAgICAgICAgIGxldCBvcmlnaW5hbCA9IHRyaXAuZmFpbChpbnNwZWN0b3IsIGVycm9yKTsKKyAgICAgICAgICAgIGxldCBjbGVhbnVwID0gKHx8IHsKKyAgICAgICAgICAgICAgICBpZiAhdHJpcC5oYW5ndXBfYWZ0ZXJfZmFpbHVyZShpbnNwZWN0b3IsIHdpbmRvdy5iZWZvcmUoKSwgJmFjdGl2ZSwgJmVycm9yKT8geworICAgICAgICAgICAgICAgICAgICByZXR1cm4gT2soZmFsc2UpOworICAgICAgICAgICAgICAgIH0KKyAgICAgICAgICAgICAgICBsZXQgZW5kZWQgPSB3aW5kb3cKKyAgICAgICAgICAgICAgICAgICAgLndhaXRfZW5kZWQoJmFjdGl2ZSwgdHJpcF9lbmQpCisgICAgICAgICAgICAgICAgICAgIC5tYXBfZXJyKHxlfCBlLnRvX3N0cmluZygpKT87CisgICAgICAgICAgICAgICAgcG9sbF90YXNrX3RyYW5zaXRpb24odHJpcF9lbmQsICJmYWlsdXJlIHJldHVybiIsIHx8IHsKKyAgICAgICAgICAgICAgICAgICAgdHJpcC5wb2xsX3JldHVybmVkKGluc3BlY3Rvciwgd2luZG93LmJlZm9yZSgpLCAmYWN0aXZlLCAmZW5kZWQpCisgICAgICAgICAgICAgICAgfSk/OworICAgICAgICAgICAgICAgIE9rOjo8XywgU3RyaW5nPih0cnVlKQorICAgICAgICAgICAgfSkoKTsKKyAgICAgICAgICAgIGxldCBjbGVhbnVwID0gbWF0Y2ggY2xlYW51cCB7CisgICAgICAgICAgICAgICAgT2sodHJ1ZSkgPT4gIm9yaWdpbmFsIEhhbmd1cCwgRW5kZWQgYW5kIHRhc2sgcmV0dXJuIG9ic2VydmVkIi50b19vd25lZCgpLAorICAgICAgICAgICAgICAgIE9rKGZhbHNlKSA9PiAib3JpZ2luYWwgY2FsbCBpcyBpbmVsaWdpYmxlIGZvciBhIGZpcnN0IGZhaWx1cmUgSGFuZ3VwIi50b19vd25lZCgpLAorICAgICAgICAgICAgICAgIEVycihjbGVhbnVwKSA9PiBmb3JtYXQhKCJvcmlnaW5hbCBjYWxsIHJldGlyZW1lbnQgcmVtYWlucyB1bnByb3ZlZDoge2NsZWFudXB9IiksCisgICAgICAgICAgICB9OworICAgICAgICAgICAgLy8gRXZlbiBhIGNvbXBsZXRlZCBjbGVhbnVwIHJldGFpbnMgdGhlIG9yaWdpbmFsIGZhaWx1cmUuIEl0IG5ldmVyCisgICAgICAgICAgICAvLyBlbnRlcnMgZmluaXNoX3JldHVybiBvciBjcmVhdGVzIHRlbGVwaG9uZSBoaXN0b3J5L2FjY2VwdGVkIGdhdGVzLgorICAgICAgICAgICAgbGV0IG9yaWdpbmFsID0gdHJpcC5mYWlsKGluc3BlY3RvciwgZm9ybWF0ISgie2Vycm9yfTsgZmFpbHVyZSBjbGVhbnVwOiB7Y2xlYW51cH0iKSk7CiAgICAgICAgICAgICByZXR1cm4gRXJyKGNhbmNlbF90ZWxlcGhvbmUod2luZG93LCBlbmQsIG9yaWdpbmFsKSk7CiAgICAgICAgIH0KICAgICB9OwpkaWZmIC0tZ2l0IGEvcnVudGltZS9kcm9pZGxvb20tc3VwZXJ2aXNvci9zcmMvbmF0aXZlX2FwcGxpY2F0aW9uX3VpX3RlbGVwaG9uZS5ycyBiL3J1bnRpbWUvZHJvaWRsb29tLXN1cGVydmlzb3Ivc3JjL25hdGl2ZV9hcHBsaWNhdGlvbl91aV90ZWxlcGhvbmUucnMKLS0tIGEvcnVudGltZS9kcm9pZGxvb20tc3VwZXJ2aXNvci9zcmMvbmF0aXZlX2FwcGxpY2F0aW9uX3VpX3RlbGVwaG9uZS5ycworKysgYi9ydW50aW1lL2Ryb2lkbG9vbS1zdXBlcnZpc29yL3NyYy9uYXRpdmVfYXBwbGljYXRpb25fdWlfdGVsZXBob25lLnJzCkBAIC00MTEsNiArNDExLDE0IEBACiAgICAgQ2FwdHVyZWQsCiAgICAgSGFuZ3VwQXR0ZW1wdGVkLAogICAgIFJldHVybmVkLAorfQorCitmbiBmYWlsdXJlX2hhbmd1cF91bmF0dGVtcHRlZCgKKyAgICBzdGFnZTogU3RhZ2UsCisgICAgY2FsbHM6ICZPcmlnaW5hbENhbGxUYXNrcywKKyAgICBoYW5ndXBfYXQ6IE9wdGlvbjxJbnN0YW50PiwKKykgLT4gYm9vbCB7CisgICAgc3RhZ2UgPT0gU3RhZ2U6OkNhcHR1cmVkICYmIGNhbGxzLmFkbWl0dGVkKCkgJiYgaGFuZ3VwX2F0LmlzX25vbmUoKQogfQogCiBwdWIgc3RydWN0IE5hdGl2ZVRlbGVwaG9uZVRyaXA8J2EsICdiPiB7CkBAIC05MzYsNiArOTQ0LDQ3IEBACiAgICAgICAgIGxldCBib2R5ID0gc2VsZi5kdW1wKGluc3BlY3Rvciwgb3JpZ2luYWwsIFJvdXRlOjpJbkNhbGwpPzsKICAgICAgICAgbGV0IGJ1dHRvbiA9IHVuaXF1ZSgmYm9keSwgImluY2FsbF9lbmRfY2FsbCIpPzsKICAgICAgICAgc2VsZi5jbGljayhpbnNwZWN0b3IsIG9yaWdpbmFsLCAmYnV0dG9uLCBSb3V0ZTo6SGFuZ3VwKQorICAgIH0KKyAgICAvLy8gQSBmYWlsZWQgY2FzZSBtYXkgc2VuZCBpdHMgZmlyc3QgSGFuZ3VwIG9ubHkgZnJvbSB0aGUgcmV0YWluZWQgQ2FwdHVyZWQKKyAgICAvLy8gY2FsbC4gVGhpcyBkb2VzIG5vdCByZXRyeSBhbiBhdHRlbXB0ZWQgZWZmZWN0IG9yIHByb2R1Y2UgYSBzdWNjZXNzIHRva2VuLgorICAgIHB1YiBmbiBoYW5ndXBfYWZ0ZXJfZmFpbHVyZSgKKyAgICAgICAgJm11dCBzZWxmLAorICAgICAgICBpbnNwZWN0b3I6ICZOYXRpdmVBcHBsaWNhdGlvbkluc3BlY3RvciwKKyAgICAgICAgb3JpZ2luYWw6ICZBY3R1YWxUZWxlcGhvbmVCZWZvcmUsCisgICAgICAgIGFjdGl2ZTogJkFjdHVhbFRlbGVwaG9uZUFjdGl2ZSwKKyAgICAgICAgZmlyc3RfZXJyb3I6ICZzdHIsCisgICAgKSAtPiBSZXN1bHQ8Ym9vbCwgU3RyaW5nPiB7CisgICAgICAgIGlmICFmYWlsdXJlX2hhbmd1cF91bmF0dGVtcHRlZChzZWxmLnN0YWdlLCAmc2VsZi5jYWxscywgc2VsZi5oYW5ndXBfYXQpCisgICAgICAgICAgICB8fCBzZWxmLmNvbm5lY3RlZC5pc19ub25lKCkKKyAgICAgICAgICAgIHx8IHNlbGYuZGlhbF9hdC5pc19ub25lKCkKKyAgICAgICAgICAgIHx8IHNlbGYucmV0dXJuZWRfYXQuaXNfc29tZSgpCisgICAgICAgICAgICB8fCBzZWxmLnNlc3Npb24ucG9pc29uZWQKKyAgICAgICAgICAgIHx8IHNlbGYuc2Vzc2lvbi5jbGVhbnVwX3N0YXJ0ZWQKKyAgICAgICAgeworICAgICAgICAgICAgcmV0dXJuIE9rKGZhbHNlKTsKKyAgICAgICAgfQorICAgICAgICBzZWxmLmd1YXJkKGluc3BlY3Rvciwgb3JpZ2luYWwpPzsKKyAgICAgICAgYWN0aXZlCisgICAgICAgICAgICAucmVxdWlyZV9iZWZvcmUob3JpZ2luYWwsIHNlbGYuZW5kKQorICAgICAgICAgICAgLm1hcF9lcnIofGV8IGUudG9fc3RyaW5nKCkpPzsKKyAgICAgICAgLy8gSm91cm5hbDo6anNvbiB1c2VzIHRoZSBoZWxkIGRpcmVjdG9yeSwgT19FWENMIGFuZCBmaWxlL2RpcmVjdG9yeQorICAgICAgICAvLyBzeW5jLiBQcmVzZXJ2ZSB0aGUgZmlyc3QgZmFpbHVyZSBiZWZvcmUgYW55IGNsZWFudXAgZWZmZWN0OyBhIHByaW9yCisgICAgICAgIC8vIGludGVudCBvciBmYWlsZWQgd3JpdGUgcHJldmVudHMgYW5vdGhlciBjbGVhbnVwIGF0dGVtcHQuCisgICAgICAgIHNlbGYuc2Vzc2lvbi5qb3VybmFsLmpzb24oCisgICAgICAgICAgICAiVEVMRVBIT05FLUZBSUxVUkUtQ0xFQU5VUC1JTlRFTlQuanNvbiIsCisgICAgICAgICAgICAmc2VyZGVfanNvbjo6anNvbiEoeworICAgICAgICAgICAgICAgICJmaXJzdF9lcnJvciI6IGZpcnN0X2Vycm9yLAorICAgICAgICAgICAgICAgICJvcmlnaW5hbF9jYXB0dXJlZF9jYWxsIjogdHJ1ZSwKKyAgICAgICAgICAgICAgICAiaGFuZ3VwX2FscmVhZHlfYXR0ZW1wdGVkIjogZmFsc2UsCisgICAgICAgICAgICAgICAgIm9yaWdpbmFsX2RlYWRsaW5lX3VuY2hhbmdlZCI6IHRydWUsCisgICAgICAgICAgICAgICAgImF1dG9tYXRpY19yZXRyeSI6IGZhbHNlLAorICAgICAgICAgICAgICAgICJjYWxsX2F1ZGlvX2hpc3RvcnlfYWNjZXB0ZWQiOiBmYWxzZSwKKyAgICAgICAgICAgIH0pLAorICAgICAgICApPzsKKyAgICAgICAgLy8gUmV1c2UgdGhlIG9yaWdpbmFsIGxpdmUgZ3VhcmRzIGFuZCBhIGZyZXNoIGZ1bGwgSW5DYWxsIHRyZWUuIFRoZQorICAgICAgICAvLyBleGlzdGluZyByZXF1ZXN0IG1hcmtzIEhhbmd1cEF0dGVtcHRlZCBiZWZvcmUgZGlzcGF0Y2hpbmcgdGhlIGNsaWNrLgorICAgICAgICBzZWxmLmhhbmd1cChpbnNwZWN0b3IsIG9yaWdpbmFsLCBhY3RpdmUpPzsKKyAgICAgICAgT2sodHJ1ZSkKICAgICB9CiAgICAgcHViIGZuIHBvbGxfcmV0dXJuZWQoCiAgICAgICAgICZtdXQgc2VsZiwKQEAgLTE0NTMsNiArMTUwMiw3NiBAQAogICAgICAgICAgICAgICAgICJmb2N1c2VkIjp0cnVlLCJkaXNwbGF5X2lkIjowLCJib3VuZHMiOlswLDAsMTIwLDIwMF19fSwibm9kZXMiOnJvd3N9KQogICAgIH0KICAgICAjW3Rlc3RdCisgICAgZm4gdGVsZXBob25lX2ZhaWx1cmVfaGFuZ3VwX2tlZXBzX29yaWdpbmFsX3VuYXR0ZW1wdGVkX3Rhc2tfYWZ0ZXJfY29udHJvbF9mYWlsdXJlKCkgeworICAgICAgICAvLyBFeGVyY2lzZSB0aGUgcmVhbCB0YXNrIHBhcnNlci9sZWRnZXIgYW5kIFVJIGNvbnRyb2wgcmVzb2x2ZXIuIFRoZXNlCisgICAgICAgIC8vIGZhY3RzIGNhbm5vdCBjb25zdHJ1Y3QgYW4gQWN0aXZlIHRva2VuIG9yIGF1dGhvcml6ZSBhbiBhY3R1YWwgY2FsbC4KKyAgICAgICAgbGV0IG9yaWdpbmFsID0gY29uY2F0ISgKKyAgICAgICAgICAgICJSb290VGFzayBpZD0zIGRpc3BsYXlJZD0wIHVzZXJJZD0wXG4iLAorICAgICAgICAgICAgIiBjb25maWd1cmF0aW9uPXsgbVdpbmRvd2luZ01vZGU9ZnVsbHNjcmVlbiB9XG4iLAorICAgICAgICAgICAgIiB0YXNrSWQ9MzogY29tLmFuZHJvaWQubGF1bmNoZXIzLy5NYWluIHVzZXJJZD0wIHZpc2libGU9dHJ1ZVxuIiwKKyAgICAgICAgICAgICJSb290VGFzayBpZD03IGRpc3BsYXlJZD0wIHVzZXJJZD0wXG4iLAorICAgICAgICAgICAgIiBjb25maWd1cmF0aW9uPXsgbVdpbmRvd2luZ01vZGU9ZnJlZWZvcm0gfVxuIiwKKyAgICAgICAgICAgICIgdGFza0lkPTc6IGNvbS5hbmRyb2lkLmRpYWxlci8uRGlhbHRhY3RzQWN0aXZpdHkgdXNlcklkPTAgdmlzaWJsZT10cnVlXG4iLAorICAgICAgICApOworICAgICAgICBsZXQgaW5jYWxsID0gb3JpZ2luYWwudG9fb3duZWQoKQorICAgICAgICAgICAgKyBjb25jYXQhKAorICAgICAgICAgICAgICAgICJSb290VGFzayBpZD0xMSBkaXNwbGF5SWQ9MCB1c2VySWQ9MFxuIiwKKyAgICAgICAgICAgICAgICAiIGNvbmZpZ3VyYXRpb249eyBtV2luZG93aW5nTW9kZT1mdWxsc2NyZWVuIH1cbiIsCisgICAgICAgICAgICAgICAgIiB0YXNrSWQ9MTE6IGNvbS5hbmRyb2lkLmRpYWxlci9jb20uYW5kcm9pZC5pbmNhbGx1aS5JbkNhbGxBY3Rpdml0eSB1c2VySWQ9MCB2aXNpYmxlPXRydWVcbiIsCisgICAgICAgICAgICApOworICAgICAgICBsZXQgYmVmb3JlID0gdGFza3M6OlRhc2tzOjpwYXJzZShvcmlnaW5hbC5hc19ieXRlcygpKS51bndyYXAoKTsKKyAgICAgICAgbGV0IGR1cmluZyA9IHRhc2tzOjpUYXNrczo6cGFyc2UoaW5jYWxsLmFzX2J5dGVzKCkpLnVud3JhcCgpOworICAgICAgICBsZXQgYnV0dG9uID0gc2VyZGVfanNvbjo6anNvbiEoeworICAgICAgICAgICAgInBhY2thZ2UiOlBBQ0tBR0UsInZpc2libGUiOnRydWUsImVuYWJsZWQiOnRydWUsInBhc3N3b3JkIjpmYWxzZSwKKyAgICAgICAgICAgICJzb3VyY2UiOiJuYXRpdmVfYWNjZXNzaWJpbGl0eSIsInJlc291cmNlLWlkIjoiY29tLmFuZHJvaWQuZGlhbGVyOmlkL2luY2FsbF9lbmRfY2FsbCIsCisgICAgICAgICAgICAid2luZG93X2lkIjoxNywiYm91bmRzX2FycmF5IjpbMCwwLDIwLDIwXSwiY2xpY2thYmxlIjp0cnVlLCJlZGl0YWJsZSI6ZmFsc2UsCisgICAgICAgIH0pOworICAgICAgICBsZXQgbWlzc2luZyA9IG5hdmlnYXRpb24oZmFsc2UpOworICAgICAgICBsZXQgbXV0IGZyZXNoID0gbWlzc2luZy5jbG9uZSgpOworICAgICAgICBmcmVzaFsibm9kZXMiXS5hc19hcnJheV9tdXQoKS51bndyYXAoKS5wdXNoKGJ1dHRvbi5jbG9uZSgpKTsKKyAgICAgICAgZnJlc2hbIndpbmRvd19jb250ZXh0Il1bInZpc2libGVfY291bnQiXSA9CisgICAgICAgICAgICBzZXJkZV9qc29uOjpqc29uIShmcmVzaFsibm9kZXMiXS5hc19hcnJheSgpLnVud3JhcCgpLmxlbigpKTsKKyAgICAgICAgbGV0IG11dCBhbWJpZ3VvdXMgPSBmcmVzaC5jbG9uZSgpOworICAgICAgICBhbWJpZ3VvdXNbIm5vZGVzIl0uYXNfYXJyYXlfbXV0KCkudW53cmFwKCkucHVzaChidXR0b24pOworICAgICAgICBhbWJpZ3VvdXNbIndpbmRvd19jb250ZXh0Il1bInZpc2libGVfY291bnQiXSA9CisgICAgICAgICAgICBzZXJkZV9qc29uOjpqc29uIShhbWJpZ3VvdXNbIm5vZGVzIl0uYXNfYXJyYXkoKS51bndyYXAoKS5sZW4oKSk7CisgICAgICAgIGZvciBmYWlsZWRfc25hcHNob3QgaW4gW21pc3NpbmcsIGFtYmlndW91c10geworICAgICAgICAgICAgbGV0IG11dCBjYWxscyA9CisgICAgICAgICAgICAgICAgT3JpZ2luYWxDYWxsVGFza3M6OmFybSh0YXNrczo6VGFza3M6OnBhcnNlKG9yaWdpbmFsLmFzX2J5dGVzKCkpLnVud3JhcCgpLCA3KS51bndyYXAoKTsKKyAgICAgICAgICAgIGFzc2VydCEoIWZhaWx1cmVfaGFuZ3VwX3VuYXR0ZW1wdGVkKFN0YWdlOjpDYXB0dXJlZCwgJmNhbGxzLCBOb25lKSk7CisgICAgICAgICAgICBjYWxscy5tYXJrX2RpYWxfYXR0ZW1wdGVkKCZiZWZvcmUpLnVud3JhcCgpOworICAgICAgICAgICAgYXNzZXJ0X2VxIShjYWxscy5vYnNlcnZlX2luY2FsbCgmZHVyaW5nKS51bndyYXAoKSwgU29tZSgxMSkpOworICAgICAgICAgICAgYXNzZXJ0ISh1bmlxdWUoJmZhaWxlZF9zbmFwc2hvdCwgImluY2FsbF9lbmRfY2FsbCIpLmlzX2VycigpKTsKKyAgICAgICAgICAgIGFzc2VydF9lcSEoY2FsbHMucmVxdWlyZV9pbmNhbGwoJmR1cmluZykudW53cmFwKCksIDExKTsKKyAgICAgICAgICAgIGFzc2VydCEoIWZhaWx1cmVfaGFuZ3VwX3VuYXR0ZW1wdGVkKAorICAgICAgICAgICAgICAgIFN0YWdlOjpDb25uZWN0ZWQsCisgICAgICAgICAgICAgICAgJmNhbGxzLAorICAgICAgICAgICAgICAgIE5vbmUKKyAgICAgICAgICAgICkpOworICAgICAgICAgICAgYXNzZXJ0IShmYWlsdXJlX2hhbmd1cF91bmF0dGVtcHRlZChTdGFnZTo6Q2FwdHVyZWQsICZjYWxscywgTm9uZSkpOworICAgICAgICAgICAgYXNzZXJ0ISghZmFpbHVyZV9oYW5ndXBfdW5hdHRlbXB0ZWQoCisgICAgICAgICAgICAgICAgU3RhZ2U6OkNhcHR1cmVkLAorICAgICAgICAgICAgICAgICZjYWxscywKKyAgICAgICAgICAgICAgICBTb21lKEluc3RhbnQ6Om5vdygpKQorICAgICAgICAgICAgKSk7CisgICAgICAgICAgICBhc3NlcnQhKHVuaXF1ZSgmZnJlc2gsICJpbmNhbGxfZW5kX2NhbGwiKS5pc19vaygpKTsKKyAgICAgICAgICAgIC8vIEFuIHVuY2VydGFpbiBhY3R1YWwgZWZmZWN0IHdvdWxkIGxlYXZlIHRoaXMgZXhpc3RpbmcgbGVkZ2VyCisgICAgICAgICAgICAvLyBtYXJrZWQuIE5laXRoZXIgYSBzdGFsZSBDYXB0dXJlZCBlbnVtIG5vciBhIGZyZXNoIFVJIHJlLWFybXMgaXQuCisgICAgICAgICAgICBjYWxscy5tYXJrX2hhbmd1cF9hdHRlbXB0ZWQoJmR1cmluZykudW53cmFwKCk7CisgICAgICAgICAgICBhc3NlcnQhKCFmYWlsdXJlX2hhbmd1cF91bmF0dGVtcHRlZChTdGFnZTo6Q2FwdHVyZWQsICZjYWxscywgTm9uZSkpOworICAgICAgICAgICAgYXNzZXJ0ISghZmFpbHVyZV9oYW5ndXBfdW5hdHRlbXB0ZWQoCisgICAgICAgICAgICAgICAgU3RhZ2U6Okhhbmd1cEF0dGVtcHRlZCwKKyAgICAgICAgICAgICAgICAmY2FsbHMsCisgICAgICAgICAgICAgICAgTm9uZQorICAgICAgICAgICAgKSk7CisgICAgICAgICAgICBhc3NlcnQhKGNhbGxzLm1hcmtfaGFuZ3VwX2F0dGVtcHRlZCgmZHVyaW5nKS5pc19lcnIoKSk7CisgICAgICAgICAgICBhc3NlcnQhKCFjYWxscy5jYW5fZmluaXNoX25vcm1hbCgpKTsKKyAgICAgICAgICAgIGFzc2VydCEoIWNhbGxzLm9ic2VydmVfcmV0dXJuKCZkdXJpbmcpLnVud3JhcCgpKTsKKyAgICAgICAgICAgIGFzc2VydCEoY2FsbHMub2JzZXJ2ZV9yZXR1cm4oJmJlZm9yZSkudW53cmFwKCkpOworICAgICAgICAgICAgYXNzZXJ0ISghZmFpbHVyZV9oYW5ndXBfdW5hdHRlbXB0ZWQoU3RhZ2U6OlJldHVybmVkLCAmY2FsbHMsIE5vbmUpKTsKKyAgICAgICAgfQorICAgIH0KKyAgICAjW3Rlc3RdCiAgICAgZm4gdGVsZXBob25lX3ByZWZlcmVuY2VzX3JlamVjdF9jbGlwcGVkX21pc3NpbmdfYW5kX2FtYmlndW91c19uYXZpZ2F0aW9uKCkgewogICAgICAgICBmb3Igdm0gaW4gW2ZhbHNlLCB0cnVlXSB7CiAgICAgICAgICAgICBsZXQgYWN0dWFsID0gdGFiX3ByZWZlcmVuY2VzKCZuYXZpZ2F0aW9uKHZtKSkudW53cmFwKCk7Cg=="
ROOT_PATCH_SHA='7f48314e702cd6d41b3f040269538789f36731d703d89c0b0891f142546e4cb0'
def stamp():return time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
def save(name,value):
 with (w/name).open('x') as f:json.dump(value,f,ensure_ascii=False,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
 fd=os.open(w,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
 try:os.fsync(fd)
 finally:os.close(fd)
def git(*a,input=None,environment=None):
 r=subprocess.run(['/usr/bin/git','-C',str(s),*a],input=input,capture_output=True,text=True,timeout=60,env=environment)
 if r.returncode:raise RuntimeError('git failed '+r.stderr[-3000:])
 return r.stdout.strip()

lock=(w/'dialer-failure-cleanup-r31-build-r1.lock').open('x');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
if git('rev-parse','HEAD')!=base or git('status','--porcelain=v1','--untracked-files=all'):raise RuntimeError('clean R30 source boundary changed')
before={p:hashlib.sha256((s/p).read_bytes()).hexdigest() for p in changed}
if before!=expected_before:raise RuntimeError('R30 files differ from the reviewed originals')
if hashlib.sha256((s/'AGENTS.md').read_bytes()).hexdigest()!='eac22deaa59d6906afe7eef3dfc9696fbacf20e71a90590608d744b096a8ff46':raise RuntimeError('reviewed source instructions changed')
previous=json.loads((w/'PRODUCER-START.json').read_text())
tmp=w/'tmp-dialer-failure-cleanup-r31-r1';tmp.mkdir(mode=0o700)
env=os.environ.copy()
clear=['RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','CARGO_BUILD_RUSTFLAGS','CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS','CARGO_PROFILE_RELEASE_LTO','CARGO_PROFILE_RELEASE_CODEGEN_UNITS','LIBRARY_PATH']
clear+=[k for k in env if k.startswith('DROIDLOOM_GUARDIAN_')]
for k in set(clear):env.pop(k,None)
env.update(previous['guardian_binding']);env['RUSTFLAGS']='';env['CARGO_INCREMENTAL']='0'
env['RUSTC']=previous['rustc'];env['RUSTDOC']=previous['rustdoc']
env['DROIDLOOM_CUSTODIAN_LD']='/usr/bin/x86_64-linux-gnu-ld.bfd'
if str(Path(env['DROIDLOOM_CUSTODIAN_LD']).resolve())!=env['DROIDLOOM_CUSTODIAN_LD']:raise RuntimeError('normal linker alias differs')
env['PATH']=str(Path(previous['rustc']).parent)+os.pathsep+env.get('PATH','/usr/bin:/bin')
env['CARGO_TARGET_DIR']=previous['target_cache'];env['TMPDIR']=str(tmp);env['TMP']=str(tmp);env['TEMP']=str(tmp)
if '-j1' not in previous['argv']:raise RuntimeError('normal producer must use the verified one-job command')
g=Path(env['DROIDLOOM_GUARDIAN_IMAGE_PATH']).read_bytes()
if len(g)!=int(env['DROIDLOOM_GUARDIAN_IMAGE_BYTES']) or hashlib.sha256(g).hexdigest()!=env['DROIDLOOM_GUARDIAN_IMAGE_SHA256']:raise RuntimeError('original verified Guardian image differs')
owners=[]
for p in Path('/proc').iterdir():
 if not p.name.isdigit() or int(p.name)==os.getpid():continue
 try:
  a=[x.decode(errors='replace') for x in (p/'cmdline').read_bytes().split(b'\0') if x]
  if not a or Path(a[0]).name not in ('cargo','rustc'):continue
  try:cwd=os.readlink(p/'cwd')
  except OSError:cwd=''
  if '/p4-native-guardian-repair-20261205-handoff/' in cwd or any(previous['target_cache'] in x for x in a):owners.append({'pid':int(p.name),'program':Path(a[0]).name,'cwd':cwd})
 except OSError:continue
if owners:raise RuntimeError('existing target owner '+json.dumps(owners))
cg=[x.split(':',2)[2] for x in Path('/proc/self/cgroup').read_text().splitlines() if x.startswith('0::')][0]
cgroot=Path('/sys/fs/cgroup')/cg.lstrip('/')
limits={n:(cgroot/n).read_text().strip() for n in ('cpu.max','memory.max')}
quota,period=limits['cpu.max'].split()
if quota=='max' or int(quota)>2*int(period) or limits['memory.max']!='25769803776':raise RuntimeError('normal build resource limits differ')
if (w/'producer-r8').exists():raise RuntimeError('create-only producer destination already exists')

patch_bytes=base64.b64decode(PATCH_B64,validate=True)
if len(patch_bytes)!=9592 or hashlib.sha256(patch_bytes).hexdigest()!=ROOT_PATCH_SHA:raise RuntimeError('reviewed candidate transport differs')
root_patch=patch_bytes.decode()
git('apply','--check','-',input=root_patch)
git('apply','-',input=root_patch)
runtime_changed=[p for p in changed if p!='packaging/arch/version.json']
if {p:hashlib.sha256((s/p).read_bytes()).hexdigest() for p in runtime_changed}!=reviewed_after:raise RuntimeError('applied candidate differs from reviewed full files')
# Format only the new regression function; preserve every other source byte.
rustfmt=Path(previous['rustc']).with_name('rustfmt')
path='runtime/droidloom-supervisor/src/native_application_ui_telephone.rs'
body=(s/path).read_text()
marker='\n    #[test]\n    fn telephone_failure_hangup_keeps_original_unattempted_task_after_control_failure'
following='\n    #[test]\n    fn telephone_preferences_reject_clipped_missing_and_ambiguous_navigation'
if body.count(marker)!=1 or body.count(following)!=1:raise RuntimeError('new test boundaries are not unique')
pos=body.index(marker)+1;end=body.index(following,pos)+1
wrapper='mod tests {\n'+body[pos:end]+'}\n'
r=subprocess.run([str(rustfmt),'--edition','2024','--emit','stdout'],input=wrapper,capture_output=True,text=True,cwd=tmp,env=env,timeout=30)
if r.returncode or not r.stdout.startswith('mod tests {\n') or not r.stdout.endswith('}\n'):raise RuntimeError('new-test rustfmt failed '+r.stderr)
new=body[:pos]+r.stdout[len('mod tests {\n'):-2]+body[end:]
(s/path).write_text(new)
formatted=[{'path':path,'only_new_test_function':True,'original_block_bytes':end-pos,'formatted_block_bytes':len(r.stdout[len('mod tests {\n'):-2].encode())}]
git('diff','--check')
if git('diff','--name-only').splitlines()!=runtime_changed or git('ls-files','--others','--exclude-standard'):raise RuntimeError('unexpected candidate source changes')
candidate_after={p:hashlib.sha256((s/p).read_bytes()).hexdigest() for p in runtime_changed}
save('DIALER-FAILURE-CLEANUP-PREPARED-r31-r1.json',{'schema':'p4.dialer-failure-cleanup-source-prepared.v1','source':str(s),'base_head':base,'source_patch_review_sha256':ROOT_PATCH_SHA,'files_before_sha256':before,'candidate_sha256':candidate_after,'formatting':formatted,'package_release_before':30,'communication_actions_executed':False,'active_token_cloned':False,'original_trip_deadline_unchanged':True,'already_attempted_effect_retry':False})
print('DIALER_R31_FOCUSED_TESTS_START',stamp(),flush=True)
specs=[
 ('droidloom-supervisor','telephone_failure_hangup_keeps_original_unattempted_task_after_control_failure'),
 ('droidloom-supervisor','call_task_unknown_actions_and_empty_root_never_become_completed_retirement'),
 ('droidloom-applications','telephone_count_allowance_cannot_replace_the_original_local_dialer_bounds'),
 ('droidloom-applications','complete_dialer_session_bounds_match_normal_commands_and_all_retained_members'),
]
test_results=[]
for number,(package,name) in enumerate(specs,1):
 crate=s/'runtime'/package
 target_args=['--lib'] if (crate/'src/lib.rs').is_file() else ['--bin',package]
 argv=[previous['argv'][0],'test','--locked','--offline','-j1','--target','x86_64-unknown-linux-gnu','-p',package,*target_args,name,'--','--nocapture']
 start=stamp()
 stdout=w/('DIALER-FAILURE-CLEANUP-TEST-r31-r1-'+str(number)+'.stdout');stderr=w/('DIALER-FAILURE-CLEANUP-TEST-r31-r1-'+str(number)+'.stderr')
 with stdout.open('xb') as out,stderr.open('xb') as err:
  child=subprocess.Popen(argv,cwd=s,env=env,stdout=out,stderr=err);print('DIALER_R31_TEST_PID',number,package,child.pid,flush=True);code=child.wait()
 output=stdout.read_text()
 exact_one=(output.count('running 1 test')==1 and 'test result: ok. 1 passed; 0 failed;' in output and re.search(re.escape(name)+r' \.\.\. ok',output) is not None)
 row={'number':number,'package':package,'argv':argv,'started_utc':start,'finished_utc':stamp(),'exit_code':code,'exactly_one_passed':exact_one,'expected_test_name':name,'stdout_path':str(stdout),'stderr_path':str(stderr)}
 test_results.append(row);print('DIALER_R31_TEST_RESULT',json.dumps(row),flush=True)
 if code or not exact_one:break
tests_ok=(len(test_results)==4 and all(r['exit_code']==0 and r['exactly_one_passed'] for r in test_results))
save('DIALER-FAILURE-CLEANUP-TEST-RESULT-r31-r1.json',{'schema':'p4.dialer-failure-cleanup-focused-tests.v1','source_base':base,'tests':test_results,'passed':tests_ok,'communication_actions_executed':False,'runtime_call_or_audio_accepted':False,'candidate_sha256':candidate_after})
if not tests_ok:raise SystemExit(2)
if git('rev-parse','HEAD')!=base or {p:hashlib.sha256((s/p).read_bytes()).hexdigest() for p in runtime_changed}!=candidate_after:raise RuntimeError('candidate changed while tests ran')
version_path=s/'packaging/arch/version.json';version=version_path.read_text()
if hashlib.sha256(version.encode()).hexdigest()!=expected_before['packaging/arch/version.json'] or json.loads(version)['release']!=30:raise RuntimeError('package release changed during test')
version,n=re.subn(r'("release"\s*:\s*)30\b',r'\g<1>31',version)
if n!=1:raise RuntimeError('release bump is ambiguous')
version_path.write_text(version)
git('diff','--check')
if git('diff','--name-only').splitlines()!=changed or git('ls-files','--others','--exclude-standard'):raise RuntimeError('unexpected final R31 source mutation')
after={p:hashlib.sha256((s/p).read_bytes()).hexdigest() for p in changed}
diff=git('diff','--binary',base,'--',*changed)+'\n'
patch=w/'DIALER-FAILURE-CLEANUP-r31-r1.patch';patch.write_text(diff)
prep={'schema':'p4.dialer-failure-cleanup-source-fix.v1','base_head':base,'package_release_before':30,'package_release':31,'source':str(s),'files_before_sha256':before,'files_after_sha256':after,'patch_path':str(patch),'patch_bytes':len(diff.encode()),'patch_sha256':hashlib.sha256(diff.encode()).hexdigest(),'root_review_candidate_sha256':ROOT_PATCH_SHA,'original_active_token_retained':True,'connected_not_promoted_to_captured':True,'original_trip_deadline_and_counters_unchanged':True,'already_attempted_effect_retry':False,'failure_always_retained':True,'communication_actions_executed':False,'runtime_call_or_audio_accepted':False,'qualifications_executed':False,'focused_tests_passed':True}
git('add','--',*changed)
author=git('log','-1','--format=%an');email=git('log','-1','--format=%ae')
git('-c','user.name='+author,'-c','user.email='+email,'commit','-m','fix(dialer): retire failed captured calls without replaying effects')
head=git('rev-parse','HEAD');tree=git('rev-parse','HEAD^{tree}')
if head==base or git('status','--porcelain=v1','--untracked-files=all'):raise RuntimeError('incremental source is not clean after commit')
index=tmp/'replay.index';replay_env=dict(env,GIT_INDEX_FILE=str(index))
git('read-tree',base,environment=replay_env)
git('apply','--cached','--check','-',input=diff,environment=replay_env)
git('apply','--cached','-',input=diff,environment=replay_env)
replayed=git('write-tree',environment=replay_env)
if replayed!=tree:raise RuntimeError('exact R31 tree replay differs')
index.unlink()
save('DIALER-FAILURE-CLEANUP-REPLAY-r31-r1.json',{'base_head':base,'head':head,'expected_tree':tree,'replayed_tree':replayed,'exact_tree_match':True,'patch_sha256':prep['patch_sha256'],'source_clean_after':True})
save('DIALER-FAILURE-CLEANUP-FIX-RESULT-r31-r1.json',{**prep,'head':head,'tree':tree,'parent':base,'source_clean':True,'exact_tree_replay':True,'producer_build_pending':True})
print('DIALER_R31_SOURCE_COMMITTED',head,tree,stamp(),flush=True)
started=stamp()
save('DIALER-FAILURE-CLEANUP-START-r31-r1.json',{'schema':'p4.normal-current-helper-producer-build.v1','started_utc':started,'head':head,'tree':tree,'build_argv':previous['argv'],'target_cache':previous['target_cache'],'guardian_binding':previous['guardian_binding'],'rustc':previous['rustc'],'rustdoc':previous['rustdoc'],'tmpdir':str(tmp),'custodian_ld':env['DROIDLOOM_CUSTODIAN_LD'],'cleared_environment_keys':sorted(set(clear)),'limits':limits,'package_release':31,'full_producer_started':False,'test_policy':'four explicitly reviewed focused tests; no wider suite; no communication actions'})
with (w/'PRODUCER-BUILD-r8.stdout').open('xb') as out,(w/'PRODUCER-BUILD-r8.stderr').open('xb') as err:
 child=subprocess.Popen(previous['argv'],cwd=s,env=env,stdout=out,stderr=err);print('PRODUCER_CARGO_PID',child.pid,flush=True);code=child.wait()
artifact=None;count=0;success=None;errors=[]
for line in (w/'PRODUCER-BUILD-r8.stdout').open():
 try:x=json.loads(line)
 except json.JSONDecodeError:continue
 if x.get('reason')=='compiler-artifact':
  count+=1
  if x.get('target',{}).get('name')=='droidloom-update' and x.get('target',{}).get('kind')==['bin'] and x.get('executable') and not x.get('profile',{}).get('test'):artifact=x
 elif x.get('reason')=='build-finished':success=x.get('success')
 elif x.get('reason')=='compiler-message' and x.get('message',{}).get('level')=='error':errors.append(x['message'].get('rendered',''))
result={'schema':'p4.normal-producer-only-build-result.v1','started_utc':started,'finished_utc':stamp(),'exit_code':code,'source':str(s),'head':head,'tree':tree,'source_clean_after':not git('status','--porcelain=v1','--untracked-files=all'),'source_head_unchanged':git('rev-parse','HEAD')==head,'compiler_artifact_count':count,'build_success':success,'artifact':artifact,'errors':errors,'tmpdir':str(tmp),'package_release':31,'full_producer_started':False,'runtime_deployed':False,'protected_helper_update_pending':True}
def f9(z):return tuple(getattr(z,k) for k in ['st_dev','st_ino','st_mode','st_nlink','st_uid','st_gid','st_size','st_mtime_ns','st_ctime_ns'])
if code==0 and artifact is not None:
 cached=Path(artifact['executable']);pub=w/'producer-r8';pub.mkdir(mode=0o700)
 executable=pub/'droidloom-update';h=hashlib.sha256()
 with cached.open('rb') as f,executable.open('xb') as out:
  bf=os.fstat(f.fileno())
  if not stat.S_ISREG(bf.st_mode) or bf.st_size>=512*1024*1024:raise RuntimeError('normal updater exceeds native original-code bound')
  for b in iter(lambda:f.read(1024*1024),b''):out.write(b);h.update(b)
  out.flush();os.fsync(out.fileno());af=os.fstat(f.fileno());named=cached.stat()
  if f9(bf)!=f9(af) or f9(af)!=f9(named):raise RuntimeError('current producer changed during retention')
 executable.chmod(0o500)
 result['producer']={'path':str(executable),'cache_path':str(cached),'bytes':executable.stat().st_size,'sha256':h.hexdigest(),'profile':artifact.get('profile')}
 result['help']={}
 for command,required in [('complete-android17-r2-build',['--aosp','--engine','--linux-board','--rust-toolchain','--ubuntu-apparmor-archive']),('native-application-input-helper',['--socket','--parent-pid','--parent-uid','--deadline-monotonic-ns']),('native22-build-helper',['--socket','--parent-pid','--parent-uid','--deadline-monotonic-ns'])]:
  r=subprocess.run([str(executable),command,'--help'],capture_output=True,text=True,timeout=30,env=env)
  (w/('PRODUCER-HELP-r8-'+command+'.stdout')).write_text(r.stdout);(w/('PRODUCER-HELP-r8-'+command+'.stderr')).write_text(r.stderr)
  result['help'][command]={'exit':r.returncode,'required_flags':all(x in r.stdout for x in required)}
save('PRODUCER-RESULT-r8.json',result)
print('PRODUCER_BUILD_R8_RESULT',json.dumps({k:v for k,v in result.items() if k!='artifact'},ensure_ascii=False),flush=True)
sys.exit(code if code else (0 if artifact is not None and all(x['exit']==0 and x['required_flags'] for x in result.get('help',{}).values()) else 2))

