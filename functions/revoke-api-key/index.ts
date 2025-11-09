import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.58.0';
import { corsHeaders } from '../_shared/cors.ts';

const supabaseUrl = Deno.env.get('SUPABASE_URL')!;
const supabaseServiceKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;

interface RevokeKeyRequest {
  key_id: string;
}

interface ErrorResponse {
  success: false;
  error: string;
}

interface SuccessResponse {
  success: true;
  message: string;
  key_id: string;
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
    const body: RevokeKeyRequest = await req.json();
    
    if (!body.key_id) {
      const error: ErrorResponse = {
        success: false,
        error: 'key_id is required'
      };
      return new Response(JSON.stringify(error), {
        status: 400,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    // 3. Verify ownership and revoke
    const { data: keyData, error: updateError } = await supabase
      .from('api_keys')
      .update({ is_active: false })
      .eq('id', body.key_id)
      .eq('user_id', user.id)
      .select()
      .maybeSingle();

    if (updateError || !keyData) {
      const error: ErrorResponse = {
        success: false,
        error: 'API key not found or you do not have permission to revoke it'
      };
      return new Response(JSON.stringify(error), {
        status: 404,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    // 4. Return success response
    const response: SuccessResponse = {
      success: true,
      message: 'API key revoked successfully',
      key_id: keyData.id
    };

    console.log(`API key revoked for user ${user.id}: ${keyData.key_name}`);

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
