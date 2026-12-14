import { NextResponse } from "next/server";
import { integrationStatus } from "@/lib/integrations";
import { persistenceMode } from "@/lib/store";
export async function GET() { return NextResponse.json({ ok: true, app: "CyberHuntLab OSI 1.0", persistence: persistenceMode(), integrations: integrationStatus() }); }
