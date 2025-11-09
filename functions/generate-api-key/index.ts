import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.58.0';
import { corsHeaders } from '../_shared/cors.ts';

const supabaseUrl = Deno.env.get('SUPABASE_URL')!;
const supabaseServiceKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;

interface GenerateKeyRequest {
  key_name: string;
  expires_at?: string;
  scopes?: string[];
}

interface ErrorResponse {
  success: false;
  error: string;
}

interface SuccessResponse {
  success: true;
  api_key: string;
  key_id: string;
  key_name: string;
  created_at: string;
  expires_at: string | null;
}

function generateSecureKey(): string {
  const array = new Uint8Array(32);
  crypto.getRandomValues(array);
  const key = Array.from(array, byte => byte.toString(16).padStart(2, '0')).join('');
  return `lv_live_${key}`;
}

async function hashApiKey(apiKey: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(apiKey);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

Deno.serve(async (req) => {
  // Handle CORS preflight
  if (req.method === 'OPTIONS') {
    return new Response(null, { headers: corsHeaders });
  }

  const supabase = createClient(supabaseUrl, supabaseServiceKey);
  
  try {
    // 1. Authenticate with JWT
    const authHeader = req.headers.get('Authorization');
    if (!authHeader?.startsWith('Bearer ')) {
      const error: ErrorResponse = {
        success: false,
        error: 'Missing or invalid Authorization header'
      };
      return new Response(JSON.stringify(error), {
        status: 401,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    const jwt = authHeader.substring(7);
    
    // Verify JWT and get user
    const { data: { user }, error: authError } = await supabase.auth.getUser(jwt);
    
    if (authError || !user) {
      const error: ErrorResponse = {
        success: false,
        error: 'Invalid authentication token'
      };
      return new Response(JSON.stringify(error), {
        status: 401,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    // 2. Parse request body
    const body: GenerateKeyRequest = await req.json();
    
    if (!body.key_name || body.key_name.trim().length === 0) {
      const error: ErrorResponse = {
        success: false,
        error: 'key_name is required'
      };
      return new Response(JSON.stringify(error), {
        status: 400,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    // 3. Generate API key
    const apiKey = generateSecureKey();
    const apiKeyHash = await hashApiKey(apiKey);
    const apiKeyPreview = `${apiKey.substring(0, 12)}...${apiKey.substring(apiKey.length - 4)}`;

    // 4. Store in database
    const { data: keyData, error: insertError } = await supabase
      .from('api_keys')
      .insert({
        user_id: user.id,
        key_name: body.key_name.trim(),
        api_key_hash: apiKeyHash,
        api_key_preview: apiKeyPreview,
        is_active: true,
        expires_at: body.expires_at || null,
        scopes: body.scopes || ['invoice:read', 'invoice:update']
      })
      .select()
      .single();

    if (insertError) {
      console.error('Insert error:', insertError);
      const error: ErrorResponse = {
        success: false,
        error: 'Failed to generate API key'
      };
      return new Response(JSON.stringify(error), {
        status: 500,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    // 5. Return success response with actual API key (only shown once)
    const response: SuccessResponse = {
      success: true,
      api_key: apiKey,
      key_id: keyData.id,
      key_name: keyData.key_name,
      created_at: keyData.created_at,
      expires_at: keyData.expires_at
    };

    console.log(`API key generated for user ${user.id}: ${body.key_name}`);

    return new Response(JSON.stringify(response), {
      status: 200,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' }
    });

  } catch (error) {
    console.error('Unexpected error:', error);
    const errorResponse: ErrorResponse = {
      success: false,
      error: 'Internal server error'
    };
    return new Response(JSON.stringify(errorResponse), {
      status: 500,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' }
    });
  }
});
