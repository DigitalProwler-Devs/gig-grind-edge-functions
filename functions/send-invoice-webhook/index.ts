import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.38.4';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
};

interface WebhookPayload {
  invoice_id: string;
  invoice_number: string;
  invoice_amount: number;
  project_name: string;
  status: string;
  start_date: string;
  end_date: string;
  total_hours: number;
  created_at: string;
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response(null, { headers: corsHeaders });
  }

  try {
    const { invoice_id, user_id, webhook_url: provided_webhook_url } = await req.json();

    if (!invoice_id || !user_id) {
      throw new Error('Missing required parameters: invoice_id and user_id');
    }

    const supabaseUrl = Deno.env.get('SUPABASE_URL')!;
    const supabaseServiceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
    const supabase = createClient(supabaseUrl, supabaseServiceRoleKey);

    // Get webhook configuration if not provided
    let webhook_url = provided_webhook_url;
    if (!webhook_url) {
      const { data: webhookConfig, error: webhookError } = await supabase
        .from('api_webhooks')
        .select('webhook_url, is_active')
        .eq('user_id', user_id)
        .eq('is_active', true)
        .single();

      if (webhookError || !webhookConfig) {
        console.log('No active webhook configured for user:', user_id);
        return new Response(
          JSON.stringify({ success: false, message: 'No active webhook configured' }),
          { headers: { ...corsHeaders, 'Content-Type': 'application/json' }, status: 200 }
        );
      }

      webhook_url = webhookConfig.webhook_url;
    }

    // Check if this is a test webhook call
    let payload: WebhookPayload;
    
    if (invoice_id === "test-invoice-id") {
      console.log('Test mode detected, using mock invoice data');
      // Use mock data for testing
      const today = new Date().toISOString().split('T')[0];
      payload = {
        invoice_id: "test-invoice-id",
        invoice_number: "TEST-001",
        invoice_amount: 1000.00,
        project_name: "Test Project",
        status: "sent",
        start_date: today,
        end_date: today,
        total_hours: 10.0,
        created_at: new Date().toISOString(),
      };
    } else {
      // Fetch invoice data with project information
      const { data: invoice, error: invoiceError } = await supabase
        .from('invoices')
        .select(`
          *,
          projects (
            name
          )
        `)
        .eq('id', invoice_id)
        .single();

      if (invoiceError || !invoice) {
        throw new Error(`Failed to fetch invoice: ${invoiceError?.message}`);
      }

      // Prepare webhook payload
      payload = {
        invoice_id: invoice.id,
        invoice_number: invoice.invoice_number,
        invoice_amount: parseFloat(invoice.total_amount),
        project_name: invoice.projects?.name || 'Unknown Project',
        status: invoice.status,
        start_date: invoice.start_date,
        end_date: invoice.end_date,
        total_hours: parseFloat(invoice.total_hours),
        created_at: invoice.created_at,
      };
    }

    // Retry logic with exponential backoff
    const maxAttempts = 3;
    const delays = [0, 2000, 5000]; // 0s, 2s, 5s

    let lastError: Error | null = null;
    let lastResponseStatus: number | null = null;
    let lastResponseBody: string | null = null;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        console.log(`Webhook attempt ${attempt}/${maxAttempts} to ${webhook_url}`);

        // Wait before retry (except first attempt)
        if (attempt > 1) {
          await new Promise(resolve => setTimeout(resolve, delays[attempt - 1]));
        }

        // Send webhook request
        const webhookResponse = await fetch(webhook_url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(payload),
        });

        lastResponseStatus = webhookResponse.status;
        lastResponseBody = await webhookResponse.text();

        // Log the attempt
        await supabase.from('webhook_logs').insert({
          user_id,
          invoice_id,
          webhook_url,
          payload,
          status: webhookResponse.ok ? 'success' : 'failed',
          attempt_number: attempt,
          response_status: lastResponseStatus,
          response_body: lastResponseBody,
          error_message: webhookResponse.ok ? null : `HTTP ${lastResponseStatus}: ${lastResponseBody}`,
        });

        if (webhookResponse.ok) {
          console.log(`Webhook sent successfully on attempt ${attempt}`);
          return new Response(
            JSON.stringify({ 
              success: true, 
              message: 'Invoice data sent successfully',
              attempt_number: attempt 
            }),
            { headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
          );
        }

        lastError = new Error(`HTTP ${lastResponseStatus}: ${lastResponseBody}`);
        
        // If last attempt, break and log as failed
        if (attempt === maxAttempts) {
          break;
        }

        console.log(`Attempt ${attempt} failed, retrying...`);
      } catch (error) {
        lastError = error as Error;
        console.error(`Webhook attempt ${attempt} error:`, error);

        // Log the failed attempt
        await supabase.from('webhook_logs').insert({
          user_id,
          invoice_id,
          webhook_url,
          payload,
          status: attempt === maxAttempts ? 'failed' : 'retrying',
          attempt_number: attempt,
          response_status: null,
          response_body: null,
          error_message: lastError.message,
        });

        if (attempt === maxAttempts) {
          break;
        }
      }
    }

    // All attempts failed
    console.error('All webhook attempts failed:', lastError);
    return new Response(
      JSON.stringify({ 
        success: false, 
        message: 'Failed to send invoice data after 3 attempts',
        error: lastError?.message,
        last_response_status: lastResponseStatus,
        last_response_body: lastResponseBody
      }),
      { headers: { ...corsHeaders, 'Content-Type': 'application/json' }, status: 500 }
    );
  } catch (error) {
    console.error('Error in send-invoice-webhook function:', error);
    return new Response(
      JSON.stringify({ success: false, error: (error as Error).message }),
      { headers: { ...corsHeaders, 'Content-Type': 'application/json' }, status: 500 }
    );
  }
});
