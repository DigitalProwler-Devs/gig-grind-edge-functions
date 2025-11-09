import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.58.0';
import { corsHeaders } from '../_shared/cors.ts';

// Simple in-memory rate limiter (shared with update-invoice-status)
const rateLimitMap = new Map<string, { count: number; resetAt: number }>();
const RATE_LIMIT_WINDOW = 60000; // 1 minute
const RATE_LIMIT_MAX = 100;

interface GetInvoicesRequest {
  status?: 'draft' | 'sent' | 'paid';
  project_id?: string;
  limit?: number;
  offset?: number;
}

interface ErrorResponse {
  success: false;
  error: string;
  code?: string;
}

interface SuccessResponse {
  success: true;
  invoices: any[];
  pagination: {
    total: number;
    limit: number;
    offset: number;
    has_more: boolean;
  };
}

function checkRateLimit(apiKeyHash: string): boolean {
  const now = Date.now();
  const record = rateLimitMap.get(apiKeyHash);

  if (!record || now > record.resetAt) {
    rateLimitMap.set(apiKeyHash, { count: 1, resetAt: now + RATE_LIMIT_WINDOW });
    return true;
  }

  if (record.count >= RATE_LIMIT_MAX) {
    return false;
  }

  record.count++;
  return true;
}

function isValidUUID(uuid: string): boolean {
  const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  return uuidRegex.test(uuid);
}

async function logActivity(
  supabase: any,
  userId: string,
  apiKeyId: string | null,
  endpoint: string,
  method: string,
  requestBody: any,
  responseStatus: number,
  responseBody: any,
  userAgent: string | null,
  ipAddress: string | null
) {
  try {
    await supabase.from('api_activity_logs').insert({
      user_id: userId,
      api_key_id: apiKeyId,
      endpoint,
      method,
      request_body: requestBody,
      response_status: responseStatus,
      response_body: responseBody,
      user_agent: userAgent,
      ip_address: ipAddress,
    });
  } catch (error) {
    console.error('Failed to log activity:', error);
  }
}

Deno.serve(async (req) => {
  // Handle CORS preflight requests
  if (req.method === 'OPTIONS') {
    return new Response(null, { headers: corsHeaders });
  }

  const supabaseUrl = Deno.env.get('SUPABASE_URL')!;
  const supabaseKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
  const supabase = createClient(supabaseUrl, supabaseKey);

  const userAgent = req.headers.get('user-agent');
  const ipAddress = req.headers.get('x-forwarded-for') || req.headers.get('x-real-ip');

  const errorResponse = (message: string, status: number, code?: string): Response => {
    const body: ErrorResponse = { success: false, error: message, code };
    return new Response(JSON.stringify(body), {
      status,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
    });
  };

  try {
    // Only allow GET requests
    if (req.method !== 'GET') {
      return errorResponse('Method not allowed', 405, 'METHOD_NOT_ALLOWED');
    }

    // Extract and validate API key from Authorization header
    const authHeader = req.headers.get('Authorization');
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return errorResponse('Missing or invalid Authorization header', 401, 'UNAUTHORIZED');
    }

    const apiKey = authHeader.replace('Bearer ', '');
    if (!apiKey) {
      return errorResponse('API key is required', 401, 'UNAUTHORIZED');
    }

    // Hash the API key to look it up in the database
    const encoder = new TextEncoder();
    const data = encoder.encode(apiKey);
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    const apiKeyHash = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');

    // Verify API key exists and is active
    const { data: keyData, error: keyError } = await supabase
      .from('api_keys')
      .select('id, user_id, is_active, expires_at, scopes')
      .eq('api_key_hash', apiKeyHash)
      .single();

    if (keyError || !keyData) {
      await logActivity(
        supabase,
        'unknown',
        null,
        '/get-invoices',
        'GET',
        {},
        401,
        { success: false, error: 'Invalid API key' },
        userAgent,
        ipAddress
      );
      return errorResponse('Invalid API key', 401, 'INVALID_API_KEY');
    }

    if (!keyData.is_active) {
      await logActivity(
        supabase,
        keyData.user_id,
        keyData.id,
        '/get-invoices',
        'GET',
        {},
        401,
        { success: false, error: 'API key is inactive' },
        userAgent,
        ipAddress
      );
      return errorResponse('API key is inactive', 401, 'INACTIVE_API_KEY');
    }

    if (keyData.expires_at && new Date(keyData.expires_at) < new Date()) {
      await logActivity(
        supabase,
        keyData.user_id,
        keyData.id,
        '/get-invoices',
        'GET',
        {},
        401,
        { success: false, error: 'API key has expired' },
        userAgent,
        ipAddress
      );
      return errorResponse('API key has expired', 401, 'EXPIRED_API_KEY');
    }

    // Check if API key has invoice:read scope
    const scopes = keyData.scopes as string[];
    if (!scopes || !scopes.includes('invoice:read')) {
      await logActivity(
        supabase,
        keyData.user_id,
        keyData.id,
        '/get-invoices',
        'GET',
        {},
        403,
        { success: false, error: 'Insufficient permissions' },
        userAgent,
        ipAddress
      );
      return errorResponse('Insufficient permissions. Requires invoice:read scope', 403, 'INSUFFICIENT_PERMISSIONS');
    }

    // Check rate limit
    if (!checkRateLimit(apiKeyHash)) {
      await logActivity(
        supabase,
        keyData.user_id,
        keyData.id,
        '/get-invoices',
        'GET',
        {},
        429,
        { success: false, error: 'Rate limit exceeded' },
        userAgent,
        ipAddress
      );
      return errorResponse('Rate limit exceeded. Maximum 100 requests per minute', 429, 'RATE_LIMIT_EXCEEDED');
    }

    // Update last_used_at for the API key
    await supabase
      .from('api_keys')
      .update({ last_used_at: new Date().toISOString() })
      .eq('id', keyData.id);

    // Parse query parameters
    const url = new URL(req.url);
    const params: GetInvoicesRequest = {
      status: url.searchParams.get('status') as any,
      project_id: url.searchParams.get('project_id') || undefined,
      limit: parseInt(url.searchParams.get('limit') || '50'),
      offset: parseInt(url.searchParams.get('offset') || '0'),
    };

    // Validate status parameter
    if (params.status && !['draft', 'sent', 'paid'].includes(params.status)) {
      await logActivity(
        supabase,
        keyData.user_id,
        keyData.id,
        '/get-invoices',
        'GET',
        params,
        400,
        { success: false, error: 'Invalid status parameter' },
        userAgent,
        ipAddress
      );
      return errorResponse('Invalid status parameter. Must be one of: draft, sent, paid', 400, 'INVALID_STATUS');
    }

    // Validate project_id format
    if (params.project_id && !isValidUUID(params.project_id)) {
      await logActivity(
        supabase,
        keyData.user_id,
        keyData.id,
        '/get-invoices',
        'GET',
        params,
        400,
        { success: false, error: 'Invalid project_id format' },
        userAgent,
        ipAddress
      );
      return errorResponse('Invalid project_id format. Must be a valid UUID', 400, 'INVALID_PROJECT_ID');
    }

    // Validate and constrain limit
    let limit = params.limit || 50;
    if (limit > 100) limit = 100;
    if (limit < 1) limit = 1;

    // Validate offset
    let offset = params.offset || 0;
    if (offset < 0) offset = 0;

    // Build query
    let query = supabase
      .from('invoices')
      .select(`
        id,
        invoice_number,
        status,
        project_id,
        projects!inner(name),
        start_date,
        end_date,
        total_hours,
        total_amount,
        issued_at,
        paid_at,
        notes,
        created_at,
        updated_at
      `, { count: 'exact' })
      .eq('user_id', keyData.user_id)
      .order('created_at', { ascending: false });

    // Apply filters
    if (params.status) {
      query = query.eq('status', params.status);
    }
    if (params.project_id) {
      query = query.eq('project_id', params.project_id);
    }

    // Apply pagination
    query = query.range(offset, offset + limit - 1);

    const { data: invoices, error: queryError, count } = await query;

    if (queryError) {
      console.error('Database query error:', queryError);
      await logActivity(
        supabase,
        keyData.user_id,
        keyData.id,
        '/get-invoices',
        'GET',
        params,
        500,
        { success: false, error: 'Database query failed' },
        userAgent,
        ipAddress
      );
      return errorResponse('Failed to fetch invoices', 500, 'QUERY_ERROR');
    }

    // Transform data to include project name at top level
    const transformedInvoices = invoices?.map(invoice => {
      const project = invoice.projects as any;
      return {
        id: invoice.id,
        invoice_number: invoice.invoice_number,
        status: invoice.status,
        project_id: invoice.project_id,
        project_name: project?.name || null,
        start_date: invoice.start_date,
        end_date: invoice.end_date,
        total_hours: invoice.total_hours,
        total_amount: invoice.total_amount,
        issued_at: invoice.issued_at,
        paid_at: invoice.paid_at,
        notes: invoice.notes,
        created_at: invoice.created_at,
        updated_at: invoice.updated_at,
      };
    }) || [];

    const total = count || 0;
    const has_more = offset + limit < total;

    const response: SuccessResponse = {
      success: true,
      invoices: transformedInvoices,
      pagination: {
        total,
        limit,
        offset,
        has_more,
      },
    };

    await logActivity(
      supabase,
      keyData.user_id,
      keyData.id,
      '/get-invoices',
      'GET',
      params,
      200,
      { success: true, invoice_count: transformedInvoices.length },
      userAgent,
      ipAddress
    );

    return new Response(JSON.stringify(response), {
      status: 200,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
    });
  } catch (error) {
    console.error('Unexpected error:', error);
    return errorResponse('Internal server error', 500, 'INTERNAL_ERROR');
  }
});
