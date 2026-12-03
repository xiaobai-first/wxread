"""Exercise trusted TLS, authentication, HTTP forwarding, and UDP forwarding on the VPS."""
import json
import socket
import struct
import subprocess
import tempfile
import time
import sys
from pathlib import Path

server = json.loads(Path('/etc/hysteria/config.json').read_text())
with tempfile.TemporaryDirectory(prefix='hy2-test-') as temp:
    path = Path(temp) / 'client.json'
    config = {'server':'127.0.0.1:443','auth':server['auth']['password'],'tls':{'sni':sys.argv[1],'insecure':False},'http':{'listen':'127.0.0.1:18080'},'socks5':{'listen':'127.0.0.1:18081'}}
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    log = (Path(temp) / 'client.log').open('w+')
    process = subprocess.Popen(['/usr/local/bin/hysteria','client','-c',str(path),'--log-level','warn','--disable-update-check'], stdout=log, stderr=log)
    try:
        for _ in range(60):
            if process.poll() is not None:
                log.seek(0)
                raise RuntimeError(log.read().replace(config['auth'], '[redacted]'))
            try:
                with socket.create_connection(('127.0.0.1',18080),timeout=0.2):
                    break
            except OSError:
                time.sleep(0.2)
        response = subprocess.run(['curl','-sS','--max-time','20','--proxy','http://127.0.0.1:18080','-o','/dev/null','-w','%{http_code}','https://example.com/'],capture_output=True,text=True)
        assert response.returncode == 0 and response.stdout == '200', response.stderr
        print('Trusted TLS, password authentication, and HTTPS forwarding: PASS')
        # SOCKS5 UDP ASSOCIATE followed by an ordinary DNS query to Cloudflare.
        with socket.create_connection(('127.0.0.1',18081),timeout=5) as control:
            control.sendall(b'\x05\x01\x00')
            assert control.recv(2) == b'\x05\x00'
            control.sendall(b'\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00')
            answer = control.recv(256)
            assert answer[:2] == b'\x05\x00' and answer[3] == 1
            relay = (socket.inet_ntoa(answer[4:8]), struct.unpack('!H',answer[8:10])[0])
            if relay[0] == '0.0.0.0':
                relay = ('127.0.0.1', relay[1])
            dns = struct.pack('!HHHHHH',0x431a,0x0100,1,0,0,0)+b'\x07example\x03com\x00'+struct.pack('!HH',1,1)
            datagram = b'\x00\x00\x00\x01\x01\x01\x01\x01'+struct.pack('!H',53)+dns
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
                udp.settimeout(8)
                udp.sendto(datagram, relay)
                data, _ = udp.recvfrom(4096)
                offset = 10 if data[3] == 1 else 22
                assert data[offset:offset+2] == b'\x43\x1a'
                assert data[offset+3] & 0x0f == 0
            print('UDP forwarding through SOCKS5: PASS')
    finally:
        process.terminate()
        process.wait(timeout=5)
        log.close()
    # Reusing the server's trusted certificate with a wrong password must fail.
    config['auth'] = 'intentional-invalid-deployment-test'
    path.write_text(json.dumps(config))
    wrong = subprocess.run(['/usr/local/bin/hysteria','client','-c',str(path),'--log-level','warn','--disable-update-check'],capture_output=True,text=True,timeout=12)
    assert wrong.returncode != 0 and 'authentication' in wrong.stderr.lower(), 'Wrong password was not rejected as expected'
    print('Wrong-password rejection: PASS')
