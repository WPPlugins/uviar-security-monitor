<?php
/**
 * Plugin Name: UVIAR Security Monitor
 * Description: Read-only security monitoring for WordPress administrators, failed logins, and selected core files.
 * Version: 1.0.3
 * Requires at least: 5.8
 * Requires PHP: 7.4
 * License: GPL-2.0-or-later
 * Text Domain: uviar-security-monitor
 */
if (!defined('ABSPATH')) { exit; }
define('UVIAR_SECURITY_VERSION', '1.0.3');
define('UVIAR_SECURITY_PATH', plugin_dir_path(__FILE__));
require_once UVIAR_SECURITY_PATH . 'includes/class-uviar-security.php';
register_activation_hook(__FILE__, array('UVIAR_Security', 'activate'));
register_deactivation_hook(__FILE__, array('UVIAR_Security', 'deactivate'));
UVIAR_Security::init();
