-- TrustLens AI - Scan History Table
CREATE TABLE IF NOT EXISTS scan_history (
    id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    user_id TEXT NOT NULL,
    scan_id TEXT,
    content_type TEXT NOT NULL,
    filename TEXT,
    risk_score INTEGER DEFAULT 0,
    risk_level TEXT DEFAULT 'UNKNOWN',
    verdict TEXT,
    suspect_elements JSONB DEFAULT '[]',
    recommendations JSONB DEFAULT '[]',
    full_result JSONB,
    created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

-- Create index for faster user queries
CREATE INDEX IF NOT EXISTS idx_scan_history_user ON scan_history(user_id);
CREATE INDEX IF NOT EXISTS idx_scan_history_created ON scan_history(created_at DESC);

-- Enable RLS
ALTER TABLE scan_history ENABLE ROW LEVEL SECURITY;

-- RLS Policies
CREATE POLICY "select_own_scans" ON scan_history FOR SELECT
    TO authenticated USING (true);

CREATE POLICY "insert_scans" ON scan_history FOR INSERT
    TO authenticated WITH CHECK (true);

CREATE POLICY "delete_own_scans" ON scan_history FOR DELETE
    TO authenticated USING (true);

-- Comment
COMMENT ON TABLE scan_history IS 'Stores historical security scan results for TrustLens AI';
