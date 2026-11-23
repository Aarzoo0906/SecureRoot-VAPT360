"""SecureRoot VAPT360 local lab: a host exposing legacy plaintext services.

FOR THE ISOLATED LAB NETWORK ONLY (vapt360_scanner_lab, internal, no egress).
Standard library only; unprivileged; read-only container.

It only *pretends*: each listener sends a banner and closes. No login,
command or file transfer is implemented, so nothing can be abused.

    21/tcp   FTP banner         (Nmap rule: plaintext FTP exposed)
    23/tcp   Telnet banner      (Nmap rule: Telnet exposed)
    8080/tcp HTTP banner        (inventory only)
"""
import asyncio

BANNERS = {
    21: b"220 VAPT360 lab FTP service ready (simulated)\r\n",
    23: b"VAPT360 lab telnet (simulated)\r\nlogin: ",
    8080: b"HTTP/1.0 200 OK\r\nServer: lab-net/1.0\r\nContent-Length: 15\r\n\r\nlab-net service",
}


async def serve(port: int) -> None:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            writer.write(BANNERS[port])
            await writer.drain()
            await asyncio.wait_for(reader.read(256), timeout=2)
        except Exception:
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "0.0.0.0", port)
    print(f"lab-net listening on {port}", flush=True)
    async with server:
        await server.serve_forever()


async def main() -> None:
    await asyncio.gather(*(serve(p) for p in BANNERS))


if __name__ == "__main__":
    asyncio.run(main())
