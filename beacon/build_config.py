#!/usr/bin/env python3
"""Генерирует AgentConfig.h с AGENT_ID, LHOST и LPORT."""

import os
import uuid
import argparse


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    agent_id = str(uuid.uuid4())

    content = f'''#pragma once
#include <windows.h>

#define AGENT_ID "{agent_id}"

#define LHOST L"{args.host}"
#define LPORT {args.port}
'''

    out_dir = os.path.dirname(args.out)
    if out_dir and not os.path.exists(out_dir):
        os.makedirs(out_dir, exist_ok=True)

    with open(args.out, "w", encoding="utf-8") as f:
        f.write(content)

    print(f"[+] AgentConfig.h generated: {args.out}")
    print(f"    AGENT_ID: {agent_id}")
    print(f"    LHOST:    {args.host}")
    print(f"    LPORT:    {args.port}")


if __name__ == "__main__":
    main()
