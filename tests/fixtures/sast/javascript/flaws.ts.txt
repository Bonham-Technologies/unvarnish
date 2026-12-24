// Deliberately flawed: every line marked as a flaw must be reported by the named rule.
import { exec } from "node:child_process";
import { readFile } from "node:fs/promises";
import type { Request, Response } from "express";
import { NextRequest, NextResponse } from "next/server";

export async function GET(request: NextRequest, { params }: { params: { name: string } }) {
  const term = request.nextUrl.searchParams.get("q");
  await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE name = '${term}'`); // FLAW sql-injection
  const page = await readFile(`/srv/pages/${params.name}.md`, "utf8"); // FLAW path-traversal
  return NextResponse.json({ page });
}

export async function POST(request: NextRequest) {
  const { url, code } = await request.json();
  const answer = await fetch(url); // FLAW ssrf
  eval(code); // FLAW code-injection
  return NextResponse.json(await answer.json());
}

export function convert(req: Request, res: Response): void {
  const file = req.body.file as string;
  exec(`convert ${file} out.png`); // FLAW command-injection
  res.end();
}
