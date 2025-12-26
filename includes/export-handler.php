<?php
/**
 * Export Handler for generating reports
 */

if (!defined('ABSPATH')) {
    exit;
}

class AI_Security_Export_Handler {
    
    /**
     * Export report
     */
    public function export_report($report_id, $format = 'pdf') {
        $api_client = new AI_Security_API_Client();
        
        if ($format === 'pdf') {
            $url = $api_client->get_pdf_export_url($report_id);
        } else {
            $url = $api_client->get_csv_export_url($report_id);
        }
        
        return array(
            'success' => true,
            'data' => array(
                'download_url' => $url
            )
        );
    }
}
