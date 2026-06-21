import { NextRequest, NextResponse } from 'next/server';
import { createClient } from '@supabase/supabase-js';

const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL || process.env.SUPABASE_URL;
const supabaseKey = process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_ANON_KEY;

function getSupabaseClient() {
  if (!supabaseUrl || !supabaseKey) return null;
  return createClient(supabaseUrl, supabaseKey);
}

export async function GET(request: NextRequest) {
  const { searchParams } = new URL(request.url);
  const userId = searchParams.get('user_id');
  const limit = parseInt(searchParams.get('limit') || '20', 10);

  if (!userId) {
    return NextResponse.json({ error: 'user_id is required' }, { status: 400 });
  }

  const supabase = getSupabaseClient();

  if (supabase) {
    try {
      const { data, error } = await supabase
        .from('scan_history')
        .select('*')
        .eq('user_id', userId)
        .order('created_at', { ascending: false })
        .limit(limit);

      if (error) {
        throw error;
      }

      return NextResponse.json({ history: data || [] });
    } catch (e: any) {
      console.error('Supabase error:', e);
      return NextResponse.json({ history: [] });
    }
  }

  return NextResponse.json({ history: [] });
}

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { user_id, scan_id, content_type, filename, risk_score, risk_level, verdict, suspect_elements, recommendations, full_result } = body;

    if (!user_id) {
      return NextResponse.json({ error: 'user_id is required' }, { status: 400 });
    }

    const supabase = getSupabaseClient();

    if (supabase) {
      const { data, error } = await supabase
        .from('scan_history')
        .insert({
          user_id,
          scan_id,
          content_type,
          filename,
          risk_score,
          risk_level,
          verdict,
          suspect_elements: suspect_elements || [],
          recommendations: recommendations || [],
          full_result,
        })
        .select()
        .single();

      if (error) {
        console.error('Supabase insert error:', error);
        return NextResponse.json({ success: false, error: error.message }, { status: 500 });
      }

      return NextResponse.json({ success: true, saved_id: data?.id });
    }

    return NextResponse.json({ success: true });
  } catch (error: any) {
    console.error('Save scan error:', error);
    return NextResponse.json({ error: error.message || 'Failed to save scan' }, { status: 500 });
  }
}
