"""Incoming TLS private card relay. The original financial service remains behind its own UNIX-only peer."""
from __future__ import annotations
import contextlib,os,secrets,socket,time
from . import fee_connection as c,original_fee_custody as custody,on_demand_binding as native
def serve():
    custody.principal(custody.RELAY_UNIT,'solslot-api')
    b=native.load_binding();fixed=native.check(b);end=min(b['recoveryExpiresAt'],custody.peer_end())
    ctx,pin=c.transport_context('server',os.environ['CREDENTIALS_DIRECTORY'])
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);listener.bind((c.SERVER,c.PORT));listener.listen(6);listener.settimeout(2)
        while time.time()<end:
            try:incoming,peer=listener.accept()
            except TimeoutError:continue
            with incoming:
                if peer[0]!=c.CLIENT:continue
                incoming.settimeout(6)
                try:
                    with ctx.wrap_socket(incoming,server_side=True) as tls:
                        c.checked_peer(tls,pin)
                        if native.check(native.load_binding())!=fixed:raise ValueError('Changed protected order')
                        with socket.socket(socket.AF_UNIX) as original:
                            original.settimeout(6)
                            try:
                                original.connect(str(custody.GUEST_SOCK));custody.peer(original,custody.GUEST_UNIT,'solslot-govfee')
                            except (OSError,ValueError,KeyError):
                                # Health remains a real link check when the financial owner is intentionally locked.
                                nonce=secrets.token_hex(32);c.send_packet(tls,{'challenge':nonce});q=c.receive(tls)
                                if q=={'kind':'health','challenge':nonce}:c.send_packet(tls,{'challenge':nonce,'scope':'fee-channel','custodyReady':False})
                                else:c.send_packet(tls,{'error':'Denied'})
                                continue
                            h=c.receive(original);c.require(set(h)=={'challenge'},'Original financial owner is unavailable');c.send_packet(tls,h);req=c.receive(tls)
                            if req.get('kind')=='health':
                                # A verified transport and a live original process alone are not a financial-readiness attestation.
                                c.require(req=={'kind':'health','challenge':h['challenge']},'Invalid health check')
                                c.send_packet(tls,{'challenge':h['challenge'],'scope':'fee-channel','custodyReady':False})
                                continue
                            c.require(time.time()<end and req.get('kind') in ('single-split','native-fee'),'Unknown financial operation')
                            c.send_packet(original,req);answer=c.receive(original)
                            c.require(set(answer)=={'signature'} and len(bytes.fromhex(answer['signature']))==96,'Financial owner declined')
                            c.send_packet(tls,answer)
                except (OSError,ValueError,RuntimeError,TypeError,KeyError):continue
