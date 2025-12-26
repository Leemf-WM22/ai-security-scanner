<?php
/**
 * API Client for communicating with FastAPI backend
 */

if (!defined('ABSPATH')) {
    exit;
}

class AI_Security_API_Client {
    
    private $api_url;
    
    public function __construct() {
        $this->api_url = get_option('ai_security_scanner_api_url', 'http://localhost:8000');
    }
    
    /**
     * Start a new security scan
     */
    public function start_scan($data) {
        $endpoint = $this->api_url . '/api/scan/start';
        
        $response = wp_remote_post($endpoint, array(
            'headers' => array('Content-Type' => 'application/json'),
            'body' => json_encode($data),
            'timeout' => 30
        ));
        
        return $this->handle_response($response);
    }
    
    /**
     * Get scan status
     */
    public function get_scan_status($scan_id) {
        $endpoint = $this->api_url . '/api/scan/status/' . $scan_id;
        
        $response = wp_remote_get($endpoint, array(
            'timeout' => 15
        ));
        
        return $this->handle_response($response);
    }
    
    /**
     * Get scan result
     */
    public function get_scan_result($scan_id) {
        $endpoint = $this->api_url . '/api/scan/result/' . $scan_id;
        
        $response = wp_remote_get($endpoint, array(
            'timeout' => 15
        ));
        
        return $this->handle_response($response);
    }
    
    /**
     * Get list of reports
     */
    public function get_reports($limit = 50) {
        $endpoint = $this->api_url . '/api/reports/list?limit=' . $limit;
        
        $response = wp_remote_get($endpoint, array(
            'timeout' => 15
        ));
        
        return $this->handle_response($response);
    }
    
    /**
     * Get report detail
     */
    public function get_report_detail($report_id) {
        $endpoint = $this->api_url . '/api/reports/detail/' . $report_id;
        
        $response = wp_remote_get($endpoint, array(
            'timeout' => 15
        ));
        
        return $this->handle_response($response);
    }
    
    /**
     * Get PDF export URL
     */
    public function get_pdf_export_url($report_id) {
        return $this->api_url . '/api/reports/export/' . $report_id . '/pdf';
    }
    
    /**
     * Get CSV export URL
     */
    public function get_csv_export_url($report_id) {
        return $this->api_url . '/api/reports/export/' . $report_id . '/csv';
    }
    
    /**
     * Send chat message to AI
     */
    public function send_chat_message($message, $scan_id = null) {
        $endpoint = $this->api_url . '/api/scan/chat';
        
        $body = array(
            'message' => $message
        );
        
        if ($scan_id) {
            $body['scan_id'] = $scan_id;
        }
        
        $response = wp_remote_post($endpoint, array(
            'headers' => array('Content-Type' => 'application/json'),
            'body' => json_encode($body),
            'timeout' => 30
        ));
        
        return $this->handle_response($response);
    }

    /**
     * Analyze report with AI
     */
    public function analyze_report($report_id) {
        $endpoint = $this->api_url . '/api/reports/analyze/' . $report_id;
        
        $response = wp_remote_post($endpoint, array(
            'method' => 'POST',
            'timeout' => 60 // Longer timeout for AI analysis
        ));
        
        return $this->handle_response($response);
    }

    /**
     * Handle API response
     */
    private function handle_response($response) {
        if (is_wp_error($response)) {
            return array(
                'success' => false,
                'data' => array(
                    'message' => 'API connection error: ' . $response->get_error_message()
                )
            );
        }
        
        $status_code = wp_remote_retrieve_response_code($response);
        $body = wp_remote_retrieve_body($response);
        $data = json_decode($body, true);
        
        if ($status_code >= 200 && $status_code < 300) {
            return array(
                'success' => true,
                'data' => $data
            );
        } else {
            return array(
                'success' => false,
                'data' => $data ?: array('message' => 'Unknown error occurred')
            );
        }
    }
}
