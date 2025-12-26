<?php
/**
 * Plugin Name: AI-Powered Security Scanner
 * Plugin URI: https://example.com/ai-security-scanner
 * Description: AI-powered WordPress penetration testing and vulnerability scanning with automated reporting
 * Version: 1.0.0
 * Author: Your Name
 * Author URI: https://example.com
 * License: GPL v2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: ai-security-scanner
 */

// Prevent direct access
if (!defined('ABSPATH')) {
    exit;
}

// Define plugin constants
define('AI_SECURITY_SCANNER_VERSION', '1.0.0');
define('AI_SECURITY_SCANNER_PLUGIN_DIR', plugin_dir_path(__FILE__));
define('AI_SECURITY_SCANNER_PLUGIN_URL', plugin_dir_url(__FILE__));

/**
 * Main Plugin Class
 */
class AI_Security_Scanner {
    
    private static $instance = null;
    
    public static function get_instance() {
        if (null === self::$instance) {
            self::$instance = new self();
        }
        return self::$instance;
    }
    
    private function __construct() {
        $this->init_hooks();
        $this->load_dependencies();
    }
    
    private function init_hooks() {
        register_activation_hook(__FILE__, array($this, 'activate'));
        register_deactivation_hook(__FILE__, array($this, 'deactivate'));
        
        add_action('admin_menu', array($this, 'add_admin_menu'));
        add_action('admin_enqueue_scripts', array($this, 'enqueue_admin_assets'));
        add_action('wp_ajax_ai_security_start_scan', array($this, 'ajax_start_scan'));
        add_action('wp_ajax_ai_security_get_scan_status', array($this, 'ajax_get_scan_status'));
        add_action('wp_ajax_ai_security_get_reports', array($this, 'ajax_get_reports'));
        add_action('wp_ajax_ai_security_save_settings', array($this, 'ajax_save_settings'));
        add_action('wp_ajax_ai_security_get_api_url', array($this, 'ajax_get_api_url'));
        add_action('wp_ajax_ai_security_chat', array($this, 'ajax_chat_with_ai'));
        add_action('wp_ajax_ai_security_analyze_report', array($this, 'ajax_analyze_report'));
    }
    
    private function load_dependencies() {
        require_once AI_SECURITY_SCANNER_PLUGIN_DIR . 'includes/api-client.php';
        require_once AI_SECURITY_SCANNER_PLUGIN_DIR . 'includes/export-handler.php';
    }
    
    public function activate() {
        add_option('ai_security_scanner_api_url', 'http://localhost:8000');
        add_option('ai_security_scanner_settings', array(
            'auto_scan' => false,
            'scan_frequency' => 'weekly',
            'email_notifications' => false,
            'notification_email' => get_option('admin_email')
        ));
        flush_rewrite_rules();
    }
    
    public function deactivate() {
        flush_rewrite_rules();
    }
    
    public function add_admin_menu() {
        add_menu_page(
            __('AI Security Scanner', 'ai-security-scanner'),
            __('Security Scanner', 'ai-security-scanner'),
            'manage_options',
            'ai-security-scanner',
            array($this, 'render_dashboard_page'),
            'dashicons-shield-alt',
            30
        );
        
        add_submenu_page(
            'ai-security-scanner',
            __('Dashboard', 'ai-security-scanner'),
            __('Dashboard', 'ai-security-scanner'),
            'manage_options',
            'ai-security-scanner',
            array($this, 'render_dashboard_page')
        );
        
        add_submenu_page(
            'ai-security-scanner',
            __('Reports', 'ai-security-scanner'),
            __('Reports', 'ai-security-scanner'),
            'manage_options',
            'ai-security-reports',
            array($this, 'render_reports_page')
        );
        
        add_submenu_page(
            'ai-security-scanner',
            __('Settings', 'ai-security-scanner'),
            __('Settings', 'ai-security-scanner'),
            'manage_options',
            'ai-security-settings',
            array($this, 'render_settings_page')
        );
    }
    
    public function enqueue_admin_assets($hook) {
        if (strpos($hook, 'ai-security') === false) {
            return;
        }
        
        wp_enqueue_style(
            'ai-security-scanner-admin',
            AI_SECURITY_SCANNER_PLUGIN_URL . 'assets/css/admin-style.css',
            array(),
            AI_SECURITY_SCANNER_VERSION
        );
        
        wp_enqueue_script(
            'ai-security-scanner-admin',
            AI_SECURITY_SCANNER_PLUGIN_URL . 'assets/js/admin-script.js',
            array('jquery'),
            AI_SECURITY_SCANNER_VERSION,
            true
        );
        
        wp_localize_script('ai-security-scanner-admin', 'aiSecurityScanner', array(
            'ajaxUrl' => admin_url('admin-ajax.php'),
            'nonce' => wp_create_nonce('ai_security_scanner_nonce'),
            'siteUrl' => get_site_url(),
            'pluginUrl' => AI_SECURITY_SCANNER_PLUGIN_URL,
            'apiUrl' => get_option('ai_security_scanner_api_url', 'http://localhost:8000')
        ));
    }
    
    public function render_dashboard_page() {
        require_once AI_SECURITY_SCANNER_PLUGIN_DIR . 'admin/dashboard.php';
    }
    
    public function render_reports_page() {
        require_once AI_SECURITY_SCANNER_PLUGIN_DIR . 'admin/reports.php';
    }
    
    public function render_settings_page() {
        require_once AI_SECURITY_SCANNER_PLUGIN_DIR . 'admin/settings.php';
    }
    
    public function ajax_start_scan() {
        check_ajax_referer('ai_security_scanner_nonce', 'nonce');
        
        if (!current_user_can('manage_options')) {
            wp_send_json_error(array('message' => 'Unauthorized'));
            return;
        }
        
        $api_client = new AI_Security_API_Client();
        $result = $api_client->start_scan(array(
            'site_url' => get_site_url(),
            'wp_version' => get_bloginfo('version'),
            'plugins' => $this->get_installed_plugins(),
            'themes' => $this->get_installed_themes()
        ));
        
        if ($result['success']) {
            wp_send_json_success($result['data']);
        } else {
            wp_send_json_error($result['data']);
        }
    }
    
    public function ajax_get_scan_status() {
        check_ajax_referer('ai_security_scanner_nonce', 'nonce');
        
        if (!current_user_can('manage_options')) {
            wp_send_json_error(array('message' => 'Unauthorized'));
            return;
        }
        
        $scan_id = sanitize_text_field($_POST['scan_id']);
        $api_client = new AI_Security_API_Client();
        $result = $api_client->get_scan_status($scan_id);
        
        if ($result['success']) {
            wp_send_json_success($result['data']);
        } else {
            wp_send_json_error($result['data']);
        }
    }
    
    public function ajax_get_reports() {
        check_ajax_referer('ai_security_scanner_nonce', 'nonce');
        
        if (!current_user_can('manage_options')) {
            wp_send_json_error(array('message' => 'Unauthorized'));
            return;
        }
        
        $api_client = new AI_Security_API_Client();
        $result = $api_client->get_reports();
        
        if ($result['success']) {
            wp_send_json_success($result['data']);
        } else {
            wp_send_json_error($result['data']);
        }
    }
    
    public function ajax_save_settings() {
        check_ajax_referer('ai_security_scanner_nonce', 'nonce');
        
        if (!current_user_can('manage_options')) {
            wp_send_json_error(array('message' => 'Unauthorized'));
            return;
        }
        
        $api_url = sanitize_text_field($_POST['api_url']);
        update_option('ai_security_scanner_api_url', $api_url);
        
        wp_send_json_success(array('message' => 'Settings saved successfully'));
    }
    
    public function ajax_get_api_url() {
        check_ajax_referer('ai_security_scanner_nonce', 'nonce');
        
        if (!current_user_can('manage_options')) {
            wp_send_json_error(array('message' => 'Unauthorized'));
            return;
        }
        
        $api_url = get_option('ai_security_scanner_api_url', 'http://localhost:8000');
        wp_send_json_success(array('api_url' => $api_url));
    }
    
    public function ajax_chat_with_ai() {
        check_ajax_referer('ai_security_scanner_nonce', 'nonce');
        
        if (!current_user_can('manage_options')) {
            wp_send_json_error(array('message' => 'Unauthorized'));
            return;
        }
        
        $message = sanitize_text_field($_POST['message']);
        $scan_id = isset($_POST['scan_id']) ? sanitize_text_field($_POST['scan_id']) : null;
        
        $api_client = new AI_Security_API_Client();
        $result = $api_client->send_chat_message($message, $scan_id);
        
        if ($result['success']) {
            wp_send_json_success($result['data']);
        } else {
            wp_send_json_error($result['data']);
        }
    }
    
    public function ajax_analyze_report() {
        check_ajax_referer('ai_security_scanner_nonce', 'nonce');
        
        if (!current_user_can('manage_options')) {
            wp_send_json_error(array('message' => 'Unauthorized'));
            return;
        }
        
        $report_id = sanitize_text_field($_POST['report_id']);
        
        $api_client = new AI_Security_API_Client();
        $result = $api_client->analyze_report($report_id);
        
        if ($result['success']) {
            wp_send_json_success($result['data']);
        } else {
            wp_send_json_error($result['data']);
        }
    }
    
    private function get_installed_plugins() {
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        
        $all_plugins = get_plugins();
        $active_plugins = get_option('active_plugins');
        
        $plugins = array();
        foreach ($all_plugins as $plugin_path => $plugin_data) {
            // Extract slug from plugin path (e.g., 'contact-form-7/contact-form-7.php' -> 'contact-form-7')
            $slug = dirname($plugin_path);
            if ($slug === '.') {
                // Single file plugin, use filename without extension
                $slug = basename($plugin_path, '.php');
            }
            
            $plugins[] = array(
                'name' => $plugin_data['Name'],
                'version' => $plugin_data['Version'],
                'active' => in_array($plugin_path, $active_plugins),
                'path' => $plugin_path,
                'slug' => $slug
            );
        }
        
        return $plugins;
    }
    
    private function get_installed_themes() {
        $all_themes = wp_get_themes();
        $active_theme = wp_get_theme();
        
        $themes = array();
        foreach ($all_themes as $theme_slug => $theme_data) {
            $themes[] = array(
                'name' => $theme_data->get('Name'),
                'version' => $theme_data->get('Version'),
                'active' => ($theme_slug === $active_theme->get_stylesheet()),
                'slug' => $theme_slug
            );
        }
        
        return $themes;
    }
}

ai_security_scanner_init();

function ai_security_scanner_init() {
    return AI_Security_Scanner::get_instance();
}
