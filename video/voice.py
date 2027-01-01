import asyncio, json, os, sys, edge_tts
LINES = json.load(open("video/lines.json"))
VOICE = sys.argv[1] if len(sys.argv) > 1 else "en-US-AndrewNeural"
async def main():
    gate = asyncio.Semaphore(2)
    async def one(i, text):
        async with gate:
            for tries in range(4):
                try:
                    await asyncio.wait_for(edge_tts.Communicate(text, VOICE, rate="+4%").save(f"video/build/{i}.part"), 15)
                    os.replace(f"video/build/{i}.part", f"video/build/{i}.mp3"); return
                except Exception as e:
                    print(i, type(e).__name__); await asyncio.sleep(1.5 * (tries + 1))
            sys.exit(f"line {i} failed")
    await asyncio.gather(*[one(i, t) for i, t in enumerate(LINES) if len(sys.argv) < 3 or str(i) in sys.argv[2].split(",")])
asyncio.run(main())
