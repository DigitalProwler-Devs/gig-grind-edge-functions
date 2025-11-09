import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.58.0';
import { corsHeaders } from '../_shared/cors.ts';

const supabaseUrl = Deno.env.get('SUPABASE_URL')!;
const supabaseServiceKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;

interface UpdateInvoiceRequest {
  invoice_id: string;
  status: 'draft' | 'sent' | 'paid';
  paid_at?: string;
  notes?: string;
}

interface ErrorResponse {
  success: false;
  error: string;
  code: string;
}

interface SuccessResponse {
  success: true;
  invoice: {
    id: string;
    invoice_number: string;
    status: string;
    previous_status: string;
    updated_at: string;
    paid_at: string | null;
  };
  time_entries_updated?: number;
}

// Rate limiting: Simple in-memory store (for production use Redis/Supabase)
const rateLimitStore = new Map<string, { count: number; resetAt: number }>();

function checkRateLimit(apiKeyHash: string): boolean {
  const now = Date.now();
  const limit = rateLimitStore.get(apiKeyHash);
  
  if (!limit || now > limit.resetAt) {
    rateLimitStore.set(apiKeyHash, { count: 1, resetAt: now + 60000 }); // 1 minute window
    return true;
  }
  
  if (limit.count >= 100) {
    return false;
  }
  
  limit.count++;
  return true;
}

function validateStatusTransition(from: string, to: string): { valid: boolean; error?: string } {
  // Cannot unpay an invoice
  if (from === 'paid' && (to === 'draft' || to === 'sent')) {
    return { valid: false, error: `Invalid status transition: cannot change from paid to ${to}` };
  }
  
  return { valid: true };
}

async function logActivity(
  supabase: any,
  userId: string,
  apiKeyId: string,
  endpoint: string,
  method: string,
  requestBody: any,
  responseStatus: number,
  responseBody: any,
  ipAddress: string | null,
  userAgent: string | null
) {
  await supabase.from('api_activity_logs').insert({
    user_id: userId,
    api_key_id: apiKeyId,
    endpoint,
    method,
    request_body: requestBody,
    response_status: responseStatus,
    response_body: responseBody,
    ip_address: ipAddress,
    user_agent: userAgent
  });
}

Deno.serve(async (req) => {
  // Handle CORS preflight
  if (req.method === 'OPTIONS') {
    return new Response(null, { headers: corsHeaders });
  }

  const supabase = createClient(supabaseUrl, supabaseServiceKey);
  const ipAddress = req.headers.get('x-forwarded-for')?.split(',')[0] || null;
  const userAgent = req.headers.get('user-agent');
  
  try {
    // 1. Authenticate with API key
    const authHeader = req.headers.get('Authorization');
    if (!authHeader?.startsWith('Bearer ')) {
      const error: ErrorResponse = {
        success: false,
        error: 'Missing or invalid Authorization header',
        code: 'MISSING_API_KEY'
      };
      return new Response(JSON.stringify(error), {
        status: 401,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    const apiKey = authHeader.substring(7);
    
    // Hash the API key for lookup
    const encoder = new TextEncoder();
    const data = encoder.encode(apiKey);
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    const apiKeyHash = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');

    // 2. Validate API key
    const { data: keyData, error: keyError } = await supabase
      .from('api_keys')
      .select('id, user_id, is_active')
      .eq('api_key_hash', apiKeyHash)
      .eq('is_active', true)
      .maybeSingle();

    if (keyError || !keyData) {
      const error: ErrorResponse = {
        success: false,
        error: 'Invalid or inactive API key',
        code: 'INVALID_API_KEY'
      };
      return new Response(JSON.stringify(error), {
        status: 401,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    // 3. Check rate limit
    if (!checkRateLimit(apiKeyHash)) {
      const error: ErrorResponse = {
        success: false,
        error: 'Rate limit exceeded. Maximum 100 requests per minute.',
        code: 'RATE_LIMIT_EXCEEDED'
      };
      await logActivity(supabase, keyData.user_id, keyData.id, '/update-invoice-status', 'POST', null, 429, error, ipAddress, userAgent);
      return new Response(JSON.stringify(error), {
        status: 429,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    // 4. Update last used timestamp
    await supabase
      .from('api_keys')
      .update({ last_used_at: new Date().toISOString() })
      .eq('id', keyData.id);

    // 5. Parse and validate request body
    const body: UpdateInvoiceRequest = await req.json();
    
    if (!body.invoice_id || !body.status) {
      const error: ErrorResponse = {
        success: false,
        error: 'Missing required fields: invoice_id and status',
        code: 'INVALID_INPUT'
      };
      await logActivity(supabase, keyData.user_id, keyData.id, '/update-invoice-status', 'POST', body, 400, error, ipAddress, userAgent);
      return new Response(JSON.stringify(error), {
        status: 400,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    if (!['draft', 'sent', 'paid'].includes(body.status)) {
      const error: ErrorResponse = {
        success: false,
        error: 'Invalid status. Must be one of: draft, sent, paid',
        code: 'INVALID_INPUT'
      };
      await logActivity(supabase, keyData.user_id, keyData.id, '/update-invoice-status', 'POST', body, 400, error, ipAddress, userAgent);
      return new Response(JSON.stringify(error), {
        status: 400,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    // 6. Get current invoice
    const { data: invoice, error: invoiceError } = await supabase
      .from('invoices')
      .select('id, invoice_number, status, user_id')
      .eq('id', body.invoice_id)
      .eq('user_id', keyData.user_id)
      .maybeSingle();

    if (invoiceError || !invoice) {
      const error: ErrorResponse = {
        success: false,
        error: 'Invoice not found or you do not have access to it',
        code: 'INVOICE_NOT_FOUND'
      };
      await logActivity(supabase, keyData.user_id, keyData.id, '/update-invoice-status', 'POST', body, 404, error, ipAddress, userAgent);
      return new Response(JSON.stringify(error), {
        status: 404,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    // 7. Validate status transition
    const transition = validateStatusTransition(invoice.status, body.status);
    if (!transition.valid) {
      const error: ErrorResponse = {
        success: false,
        error: transition.error!,
        code: 'INVALID_TRANSITION'
      };
      await logActivity(supabase, keyData.user_id, keyData.id, '/update-invoice-status', 'POST', body, 400, error, ipAddress, userAgent);
      return new Response(JSON.stringify(error), {
        status: 400,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    // 8. Update invoice
    const updateData: any = {
      status: body.status,
      updated_at: new Date().toISOString()
    };

    if (body.status === 'paid') {
      updateData.paid_at = body.paid_at || new Date().toISOString();
    }

    if (body.notes !== undefined) {
      updateData.notes = body.notes;
    }

    const { data: updatedInvoice, error: updateError } = await supabase
      .from('invoices')
      .update(updateData)
      .eq('id', body.invoice_id)
      .select()
      .single();

    if (updateError) {
      const error: ErrorResponse = {
        success: false,
        error: 'Failed to update invoice',
        code: 'SERVER_ERROR'
      };
      await logActivity(supabase, keyData.user_id, keyData.id, '/update-invoice-status', 'POST', body, 500, error, ipAddress, userAgent);
      return new Response(JSON.stringify(error), {
        status: 500,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    // 9. If marked as paid, update time entries
    let timeEntriesUpdated = 0;
    if (body.status === 'paid' && invoice.status !== 'paid') {
      const { count } = await supabase
        .from('time_entries')
        .update({ 
          is_paid: true, 
          paid_at: updateData.paid_at,
          invoice_id: body.invoice_id
        })
        .eq('invoice_id', body.invoice_id)
        .eq('is_paid', false);
      
      timeEntriesUpdated = count || 0;
    }

    // 10. Build success response
    const response: SuccessResponse = {
      success: true,
      invoice: {
        id: updatedInvoice.id,
        invoice_number: updatedInvoice.invoice_number,
        status: updatedInvoice.status,
        previous_status: invoice.status,
        updated_at: updatedInvoice.updated_at,
        paid_at: updatedInvoice.paid_at
      }
    };

    if (timeEntriesUpdated > 0) {
      response.time_entries_updated = timeEntriesUpdated;
    }

    // 11. Log activity
    await logActivity(supabase, keyData.user_id, keyData.id, '/update-invoice-status', 'POST', body, 200, response, ipAddress, userAgent);

    console.log(`Invoice ${updatedInvoice.invoice_number} status updated from ${invoice.status} to ${body.status}`);

    return new Response(JSON.stringify(response), {
      status: 200,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' }
    });

  } catch (error) {
    console.error('Unexpected error:', error);
    const errorResponse: ErrorResponse = {
      success: false,
      error: 'Internal server error',
      code: 'SERVER_ERROR'
    };
    return new Response(JSON.stringify(errorResponse), {
      status: 500,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' }
    });
  }
});
