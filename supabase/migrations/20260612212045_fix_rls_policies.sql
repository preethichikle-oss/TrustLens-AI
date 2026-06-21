-- Fix RLS Policies for scan_history table
-- Remove overly permissive policies and replace with proper ownership-based policies

-- Drop existing policies
DROP POLICY IF EXISTS "select_own_scans" ON scan_history;
DROP POLICY IF EXISTS "insert_scans" ON scan_history;
DROP POLICY IF EXISTS "delete_own_scans" ON scan_history;

-- Create proper RLS policies that restrict access based on user ownership

-- SELECT: Users can only read their own scans
CREATE POLICY "select_own_scans" ON scan_history FOR SELECT
    TO authenticated USING (user_id = auth.uid()::text);

-- INSERT: Users can only insert scans for themselves
CREATE POLICY "insert_own_scans" ON scan_history FOR INSERT
    TO authenticated WITH CHECK (user_id = auth.uid()::text);

-- UPDATE: Users can only update their own scans
CREATE POLICY "update_own_scans" ON scan_history FOR UPDATE
    TO authenticated USING (user_id = auth.uid()::text)
    WITH CHECK (user_id = auth.uid()::text);

-- DELETE: Users can only delete their own scans
CREATE POLICY "delete_own_scans" ON scan_history FOR DELETE
    TO authenticated USING (user_id = auth.uid()::text);
