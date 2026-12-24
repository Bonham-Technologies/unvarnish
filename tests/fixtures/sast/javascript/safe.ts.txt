// The safe form of each flaw: no rule may report any line. The marks say what each covers.
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { basename, join } from "node:path";
import { NextRequest, NextResponse } from "next/server";

export async function GET(request: NextRequest, { params }: { params: { name: string } }) {
  const term = request.nextUrl.searchParams.get("q");
  await prisma.$queryRaw`SELECT * FROM users WHERE name = ${term}`; // SAFE sql-injection
  await prisma.user.findMany({ where: { name: term } }); // SAFE sql-injection
  const page = await readFile(join("/srv/pages", basename(params.name)), "utf8"); // SAFE path-traversal
  return NextResponse.json({ page });
}

export async function POST(request: NextRequest) {
  const { file } = await request.json();
  execFile("convert", [file, "out.png"]); // SAFE command-injection
  return NextResponse.json({});
}
