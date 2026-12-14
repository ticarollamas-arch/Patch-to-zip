import { NextResponse } from "next/server";
import { listProjects } from "@/lib/store";
export async function GET() { return NextResponse.json({ projects: await listProjects().catch(() => []) }); }
