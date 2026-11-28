<?php
if (!defined('ABSPATH')) { exit; }
final class UVIAR_Security {
    const EVENTS = 'uviar_security_events';
    const BASELINE = 'uviar_security_core_baseline';
    const CRON = 'uviar_security_daily_scan';
    const MAX_EVENTS = 150;
    const RETENTION_DAYS = 30;
    const EMAIL_ALERTS = 'uviar_security_email_alerts';
    const ALERT_EMAIL = 'uviar_security_alert_email';
    const PENDING_EMAIL = 'uviar_security_pending_email';
    const LOGIN_ATTEMPTS = 'uviar_security_login_attempts';
    const ALERT_COOLDOWNS = 'uviar_security_alert_cooldowns';
    const LOGIN_THRESHOLD = 'uviar_security_login_threshold';
    const LOGIN_COOLDOWN = 'uviar_security_login_cooldown';
    const LOGIN_WINDOW = 'uviar_security_login_window';
    const LAST_ALERT = 'uviar_security_last_alert';
    const WELCOME_SEEN = 'uviar_security_welcome_seen';
    const FILE_ALERT_STATE = 'uviar_security_file_alert_state';
    const ABSENCE_META = '_uviar_security_absence_snapshot';
    const ABSENCE_CRON = 'uviar_security_absence_check';
    const ABSENCE_STATUS = '_uviar_security_absence_status';
    const LAST_SCAN = 'uviar_security_last_scan_result';
    const LAST_PERFORMANCE = 'uviar_security_last_scan_performance';
    const TEST_OPTION = 'uviar_security_fixture_enabled';
    const TEST_FILE = 'uviar-security-test.txt';

    public static function init() {
        add_action('admin_menu', array(__CLASS__, 'menu'));
        add_action('admin_enqueue_scripts', array(__CLASS__, 'enqueue_assets'));
        add_action('admin_init', array(__CLASS__, 'check_pending_absence')); 
        add_action('upgrader_process_complete', array(__CLASS__, 'record_update'), 10, 2);
        add_action('admin_post_uviar_security_welcome_done', array(__CLASS__, 'welcome_done'));
        add_action('user_register', array(__CLASS__, 'new_user'), 10, 1);
        add_action('set_user_role', array(__CLASS__, 'role_change'), 10, 3);
        add_action('wp_login_failed', array(__CLASS__, 'failed_login'), 10, 1);
        add_action('wp_logout', array(__CLASS__, 'absence_logout'), 10, 1);
        add_action('wp_login', array(__CLASS__, 'absence_login'), 10, 2);
        add_action(self::ABSENCE_CRON, array(__CLASS__, 'absence_compare'), 10, 2);
        add_action(self::CRON, array(__CLASS__, 'scan'));
        add_action(self::CRON, array(__CLASS__, 'prune_scheduled'));
        add_action('admin_post_uviar_security_clear_log', array(__CLASS__, 'clear_log'));
        add_action('admin_post_uviar_security_scan', array(__CLASS__, 'manual_scan'));
        add_action('admin_post_uviar_security_reset', array(__CLASS__, 'reset_baseline'));
        add_action('admin_post_uviar_security_settings', array(__CLASS__, 'save_settings'));
        add_action('admin_post_uviar_security_test_mail', array(__CLASS__, 'test_mail'));
        add_action('admin_post_uviar_security_verify_email', array(__CLASS__, 'verify_email'));
    }
    /** Log updates reported by WordPress, without declaring changed files safe. */
    public static function record_update($upgrader, $hook_extra) {
        if (!is_array($hook_extra) || ($hook_extra['action'] ?? '') !== 'update') { return; }
        $type = $hook_extra['type'] ?? '';
        if (!in_array($type, array('core', 'plugin', 'theme'), true)) { return; }
        $items = array();
        if ($type === 'plugin') {
            $items = !empty($hook_extra['plugins']) && is_array($hook_extra['plugins']) ? $hook_extra['plugins'] : array();
            if (isset($hook_extra['plugin'])) { $items[] = $hook_extra['plugin']; }
        } elseif ($type === 'theme') {
            $items = !empty($hook_extra['themes']) && is_array($hook_extra['themes']) ? $hook_extra['themes'] : array();
            if (isset($hook_extra['theme'])) { $items[] = $hook_extra['theme']; }
        } else {
            $items = array('WordPress-kern');
        }
        $items = array_values(array_unique(array_filter(array_map('sanitize_text_field', $items), 'strlen')));
        $actor = get_current_user_id() ? wp_get_current_user()->user_login : 'automatisch of onbekend';
        $label = implode(', ', array_slice($items, 0, 15));
        if (count($items) > 15) { $label .= ' (en ' . (count($items) - 15) . ' meer)'; }
        self::record('update', 'WordPress-update gemeld: ' . $type . ($label !== '' ? ' — ' . $label : '') . '; uitvoerder: ' . $actor . '. Dit is geen veiligheidsverklaring.');
    }
    public static function activate() {
        if (!wp_next_scheduled(self::CRON)) { wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', self::CRON); }
        if (false === get_option(self::BASELINE, false)) {
            self::set_baseline();
            self::record('scan', 'Eerste referentie aangemaakt op basis van huidige bestanden; dit bevestigt niet dat deze bestanden veilig zijn.');
        }
        // Older test builds may have left fixture monitoring enabled. Never expose it in a release build.
        if (get_option(self::TEST_OPTION, 'no') === 'yes') { update_option(self::TEST_OPTION, 'no', false); }
        $baseline = get_option(self::BASELINE, array());
        if (is_array($baseline) && array_key_exists(self::TEST_FILE, $baseline)) {
            unset($baseline[self::TEST_FILE]);
            update_option(self::BASELINE, $baseline, false);
        }
    }
    public static function deactivate() {
        wp_clear_scheduled_hook(self::CRON);
        wp_clear_scheduled_hook(self::ABSENCE_CRON);
        // Keep stored snapshots and log data for a possible reactivation.
    }
    private static function record($type, $message) {
        $events = self::recent_events();
        array_unshift($events, array('time' => current_time('mysql'), 'utc' => time(), 'type' => sanitize_key($type), 'message' => sanitize_text_field($message)));
        update_option(self::EVENTS, array_slice($events, 0, self::MAX_EVENTS), false);
    }
    private static function recent_events() {
        $events = get_option(self::EVENTS, array());
        if (!is_array($events)) { return array(); }
        $cutoff = time() - self::RETENTION_DAYS * DAY_IN_SECONDS;
        return array_values(array_filter($events, static function($event) use ($cutoff) {
            if (!is_array($event) || empty($event['time']) || !is_string($event['time'])) { return false; }
            try { $time = isset($event['utc']) ? absint($event['utc']) : (new DateTimeImmutable($event['time'], wp_timezone()))->getTimestamp(); } catch (Exception $e) { return false; }
            return false !== $time && $time >= $cutoff;
        }));
    }
    private static function event_time($event) {
        // New events use absolute timestamps; old events retain their original local display.
        return isset($event['utc']) ? wp_date('Y-m-d H:i:s', absint($event['utc'])) : (string) ($event['time'] ?? '');
    }
    private static function recipient() {
        $verified = get_option(self::ALERT_EMAIL, '');
        return is_email($verified) ? $verified : get_option('admin_email');
    }
    public static function verify_email() {
        if (!current_user_can('manage_options')) { wp_die('Onvoldoende rechten', '', array('response' => 403)); }
        $nonce = isset($_GET['_wpnonce']) ? sanitize_text_field(wp_unslash($_GET['_wpnonce'])) : '';
        if (!wp_verify_nonce($nonce, 'uviar_security_verify_email')) { wp_die('Ongeldige of verlopen bevestigingslink.', '', array('response' => 403)); }
        $token = isset($_GET['token']) ? sanitize_text_field(wp_unslash($_GET['token'])) : '';
        $pending = get_option(self::PENDING_EMAIL, array());
        if (is_array($pending) && !empty($pending['email']) && !empty($pending['hash']) && !empty($pending['expires']) && time() <= $pending['expires'] && hash_equals($pending['hash'], hash('sha256', $token))) {
            update_option(self::ALERT_EMAIL, sanitize_email($pending['email']), false);
            delete_option(self::PENDING_EMAIL);
            self::record('admin', 'E-mailadres voor beveiligingsmeldingen geverifieerd en gewijzigd.');
            $notice = 'email_verified';
        } else { $notice = 'email_invalid'; }
        wp_safe_redirect(add_query_arg('uviar_notice', $notice, admin_url('admin.php?page=uviar-security')));
        exit;
    }
    private static function prune_events() {
        $old = get_option(self::EVENTS, array());
        $recent = array_slice(self::recent_events(), 0, self::MAX_EVENTS);
        if ($recent !== $old) { update_option(self::EVENTS, $recent, false); }
        return $recent;
    }
    public static function prune_scheduled() { self::prune_events(); }
    public static function clear_log() {
        if (!current_user_can('manage_options')) { wp_die('Onvoldoende rechten', '', array('response' => 403)); }
        check_admin_referer('uviar_security_clear_log');
        update_option(self::EVENTS, array(), false);
        wp_safe_redirect(add_query_arg('uviar_notice', 'cleared', admin_url('admin.php?page=uviar-security')));
        exit;
    }
    public static function new_user($user_id) {
        $user = get_userdata($user_id);
        if ($user && in_array('administrator', (array) $user->roles, true)) {
            self::record('admin', 'Beheerdersaccount aangemaakt: gebruiker-ID ' . absint($user_id));
            self::alert_admin('Nieuw beheerdersaccount aangemaakt', $user_id);
        }
    }
    public static function role_change($user_id, $role, $old_roles) {
        if ('administrator' === $role && !in_array('administrator', (array) $old_roles, true)) {
            self::record('admin', 'Beheerdersrechten toegekend aan gebruiker-ID ' . absint($user_id));
            self::alert_admin('Beheerdersrechten toegekend', $user_id);
        }
    }
    public static function failed_login($username) {
        // No passwords, IP addresses, or raw usernames are stored.
        $now = time();
        $attempts = get_option(self::LOGIN_ATTEMPTS, array());
        if (!is_array($attempts)) { $attempts = array(); }
        $window = self::setting_int(self::LOGIN_WINDOW, 10, 1, 60);
        $attempts = array_values(array_filter($attempts, static function($timestamp) use ($now, $window) {
            return is_numeric($timestamp) && (int) $timestamp > $now - $window * MINUTE_IN_SECONDS;
        }));
        $attempts[] = $now;
        $attempts = array_slice($attempts, -500); // Bound storage during high-volume login attacks.
        update_option(self::LOGIN_ATTEMPTS, $attempts, false);
        $threshold = self::setting_int(self::LOGIN_THRESHOLD, 5, 2, 30);
        if (count($attempts) === 1) { self::record('login', 'Mislukte inlogpoging gedetecteerd; verdere pogingen worden samengevat'); }
        if (count($attempts) === $threshold) { self::record('login', 'Drempel voor mislukte inlogpogingen bereikt: ' . $threshold . ' binnen ' . $window . ' minuten'); }
        if (count($attempts) >= $threshold) {
            self::send_alert('failed_logins', 'Meerdere mislukte inlogpogingen',
                "Er zijn minstens " . self::setting_int(self::LOGIN_THRESHOLD, 5, 2, 30) . " mislukte inlogpogingen binnen " . $window . " minuten geregistreerd.\nControleer je WordPress-beveiliging.",
                self::setting_int(self::LOGIN_COOLDOWN, 60, 5, 1440) * MINUTE_IN_SECONDS);
        }
    }
    private static function alert_admin($subject, $user_id) {
        if ('yes' !== get_option(self::EMAIL_ALERTS, 'no')) { return; }
        $email = self::recipient();
        if (!is_email($email)) { return; }
        $body = "UVIAR Security heeft een wijziging in beheerdersrechten geregistreerd.\n"
            . "Gebruiker-ID: " . absint($user_id) . "\n"
            . "Website: " . home_url('/') . "\n"
            . "Controleer de gebruikerslijst in WordPress.\n"
            . "Dit is een automatische melding; de wijziging is niet geblokkeerd.";
        self::send_alert('admin_' . absint($user_id), $subject, $body, 10 * MINUTE_IN_SECONDS);
    }
    private static function send_alert($key, $subject, $body, $cooldown) {
        if ('yes' !== get_option(self::EMAIL_ALERTS, 'no')) { return false; }
        $email = self::recipient();
        if (!is_email($email)) { return false; }
        $now = time();
        $cooldowns = get_option(self::ALERT_COOLDOWNS, array());
        if (!is_array($cooldowns)) { $cooldowns = array(); }
        $cooldowns = array_filter($cooldowns, static function($until) use ($now) {
            return is_numeric($until) && (int) $until > $now;
        });
        if (isset($cooldowns[$key])) { return false; }
        // Store cooldown only when WordPress accepts the message for delivery.
        $sent = wp_mail($email, '[UVIAR Security] ' . $subject,
            $body . "\n\nWebsite: " . home_url('/') .
            "\nDeze plugin registreert alleen; hij blokkeert niets.");
        if ($sent) {
            $cooldowns[$key] = $now + absint($cooldown);
            update_option(self::ALERT_COOLDOWNS, $cooldowns, false);
            update_option(self::LAST_ALERT, array('time' => current_time('mysql'), 'subject' => sanitize_text_field($subject)), false);
        }
        return $sent;
    }
    private static function setting_int($name, $default, $min, $max) {
        $value = get_option($name, $default);
        if (!is_numeric($value)) { return $default; }
        return max($min, min($max, (int) $value));
    }
    public static function test_mail() {
        if (!current_user_can('manage_options')) { wp_die('Onvoldoende rechten', '', array('response' => 403)); }
        check_admin_referer('uviar_security_test_mail');
        $recipient = self::recipient();
        $sent = is_email($recipient) && wp_mail($recipient, '[UVIAR Security] Testmelding',
            "Dit is een testmelding van UVIAR Security.\n\nWebsite: " . home_url('/') .
            "\nDe mail is door WordPress aangeboden aan de mailserver. Controleer ook je spammap.");
        wp_safe_redirect(add_query_arg('uviar_notice', $sent ? 'mail_sent' : 'mail_failed', admin_url('admin.php?page=uviar-security')));
        exit;
    }
    public static function save_settings() {
        if (!current_user_can('manage_options')) { wp_die('Onvoldoende rechten', '', array('response' => 403)); }
        check_admin_referer('uviar_security_settings');
        $email_notice = 'saved';
        if (isset($_POST['alert_email'])) {
            $requested = sanitize_email(wp_unslash($_POST['alert_email']));
            $pending = get_option(self::PENDING_EMAIL, array());
            $pending_email = is_array($pending) ? (string) ($pending['email'] ?? '') : '';
            if (!is_email($requested)) {
                $email_notice = 'email_bad_address';
            } elseif (strcasecmp($requested, self::recipient()) === 0) {
                // Returning to the verified address cancels a mistaken pending change.
                if (!empty($pending_email)) {
                    delete_option(self::PENDING_EMAIL);
                    self::record('admin', 'Onbevestigde wijziging van meldingsadres geannuleerd; actief adres ongewijzigd.');
                }
            } elseif (strcasecmp($requested, $pending_email) === 0 && !empty($pending['expires']) && time() <= (int) $pending['expires']) {
                $email_notice = 'email_pending';
            } else {
                $token = wp_generate_password(48, false, false);
                $url = add_query_arg(array('action'=>'uviar_security_verify_email','token'=>$token,'_wpnonce'=>wp_create_nonce('uviar_security_verify_email')), admin_url('admin-post.php'));
                $sent = wp_mail($requested, '[UVIAR Security] Bevestig meldingsadres', "Bevestig dit adres binnen 24 uur door de volgende link te openen terwijl je als beheerder bent ingelogd:\n" . $url . "\n\nHeb je dit niet aangevraagd? Negeer deze mail.");
                if ($sent) {
                    update_option(self::PENDING_EMAIL, array('email'=>$requested, 'hash'=>hash('sha256', $token), 'expires'=>time()+DAY_IN_SECONDS), false);
                    $email_notice = 'email_pending';
                } else {
                    $email_notice = 'email_send_failed';
                }
            }
        }
        // Only change the alert toggle when its settings field is actually part of the submitted form.
        // An absent checkbox alone must not silently disable security notifications.
        if (isset($_POST['email_alerts_present']) && '1' === sanitize_text_field(wp_unslash($_POST['email_alerts_present']))) {
            $alerts_value = isset($_POST['email_alerts']) ? sanitize_text_field(wp_unslash($_POST['email_alerts'])) : 'no';
            update_option(self::EMAIL_ALERTS, 'yes' === $alerts_value ? 'yes' : 'no', false);
        }
        $threshold = isset($_POST['login_threshold']) ? absint(wp_unslash($_POST['login_threshold'])) : self::setting_int(self::LOGIN_THRESHOLD, 5, 2, 30);
        $cooldown = isset($_POST['login_cooldown']) ? absint(wp_unslash($_POST['login_cooldown'])) : self::setting_int(self::LOGIN_COOLDOWN, 60, 5, 1440);
        $window = isset($_POST['login_window']) ? absint(wp_unslash($_POST['login_window'])) : self::setting_int(self::LOGIN_WINDOW, 10, 1, 60);
        update_option(self::LOGIN_THRESHOLD, max(2, min(30, $threshold)), false);
        update_option(self::LOGIN_COOLDOWN, max(5, min(1440, $cooldown)), false);
        update_option(self::LOGIN_WINDOW, max(1, min(60, $window)), false);
        wp_safe_redirect(add_query_arg('uviar_notice', $email_notice, admin_url('admin.php?page=uviar-security')));
        exit;
    }
    private static function core_files() {
        $files = array('wp-login.php', 'wp-settings.php', 'wp-load.php', 'wp-includes/version.php');
        return $files;
    }
    private static function fixture_path() {
        $uploads = wp_upload_dir();
        if (!empty($uploads['error']) || empty($uploads['basedir'])) { return false; }
        return trailingslashit($uploads['basedir']) . self::TEST_FILE;
    }
    private static function monitored_path($relative) {
        return $relative === self::TEST_FILE ? self::fixture_path() : ABSPATH . $relative;
    }
    private static function hashes() {
        $hashes = array();
        foreach (self::core_files() as $relative) {
            $path = self::monitored_path($relative);
            $hashes[$relative] = is_file($path) && is_readable($path) ? hash_file('sha256', $path) : null;
        }
        return $hashes;
    }
    private static function set_baseline() { update_option(self::BASELINE, self::hashes(), false); }
    /** Capture only selected file fingerprints on an explicit administrator logout. */
    public static function absence_logout($user_id = 0) {
        $user_id = absint($user_id);
        if (!$user_id || !user_can($user_id, 'manage_options')) { return; }
        update_user_meta($user_id, self::ABSENCE_META, array(
            'time' => time(), 'hashes' => self::hashes()
        ));
    }
    /** Schedule a deferred comparison; retain the snapshot until a check finishes. */
    public static function absence_login($user_login, $user) {
        if (!$user instanceof WP_User || !user_can($user, 'manage_options')) { return; }
        $snapshot = get_user_meta($user->ID, self::ABSENCE_META, true);
        if (!is_array($snapshot) || empty($snapshot['time']) || !isset($snapshot['hashes']) || !is_array($snapshot['hashes'])) { return; }
        $time = absint($snapshot['time']);
        if ($time > time() || $time < time() - 30 * DAY_IN_SECONDS) {
            update_user_meta($user->ID, self::ABSENCE_STATUS, array('state'=>'failed', 'time'=>time(), 'detail'=>'Beginstatus is ongeldig of verlopen'));
            return;
        }
        $hashes = array();
        foreach (self::core_files() as $file) {
            $value = $snapshot['hashes'][$file] ?? null;
            $hashes[$file] = is_string($value) && preg_match('/^[a-f0-9]{64}$/', $value) ? $value : null;
        }
        $args = array($user->ID, array('time'=>$time, 'hashes'=>$hashes));
        // WordPress rejects duplicate single events within ten minutes. Reuse an existing
        // matching event instead of incorrectly reporting a scheduling failure.
        $existing = wp_next_scheduled(self::ABSENCE_CRON, $args);
        if ($existing) {
            update_user_meta($user->ID, self::ABSENCE_STATUS, array('state'=>'scheduled', 'time'=>min(time(), max(0, (int)$existing - 60)), 'detail'=>'Bestaande controle wordt gebruikt; WP-Cron kan later uitvoeren'));
            return;
        }
        $result = wp_schedule_single_event(time() + 60, self::ABSENCE_CRON, $args, true);
        if (is_wp_error($result) && $result->get_error_code() === 'duplicate_event') {
            // A concurrent request may have scheduled the same check in the meantime.
            $existing = wp_next_scheduled(self::ABSENCE_CRON, $args);
            if ($existing) {
                update_user_meta($user->ID, self::ABSENCE_STATUS, array('state'=>'scheduled', 'time'=>min(time(), max(0, (int)$existing - 60)), 'detail'=>'Bestaande controle wordt gebruikt; WP-Cron kan later uitvoeren'));
                return;
            }
        }
        if (is_wp_error($result) || !$result) {
            // Keep the snapshot, so the admin-side fallback can still perform the check.
            update_user_meta($user->ID, self::ABSENCE_STATUS, array('state'=>'scheduled', 'time'=>time(), 'detail'=>'WP-Cron kon niet plannen; controle volgt bij volgend beheerbezoek na 60 seconden'));
            self::record('scan', 'Afwezigheidscontrole: WP-Cron-planning mislukt voor beheerder (ID ' . $user->ID . '); terugvalcontrole beschikbaar.');
            return;
        }
        update_user_meta($user->ID, self::ABSENCE_STATUS, array('state'=>'scheduled', 'time'=>time(), 'detail'=>'Controle ingepland; WP-Cron kan later uitvoeren'));
    }
    /** WP-Cron can be late on low-traffic test sites. Finish a due check on an administrator visit. */
    public static function check_pending_absence() {
        if (!current_user_can('manage_options')) { return; }
        $id = get_current_user_id();
        $status = get_user_meta($id, self::ABSENCE_STATUS, true);
        if (!is_array($status) || ($status['state'] ?? '') !== 'scheduled') { return; }
        $snapshot = get_user_meta($id, self::ABSENCE_META, true);
        if (!is_array($snapshot) || !isset($snapshot['hashes'], $snapshot['time'])) {
            update_user_meta($id, self::ABSENCE_STATUS, array('state'=>'failed','time'=>time(),'detail'=>'Beginmeting ontbreekt'));
            self::record('scan', 'Afwezigheidscontrole mislukt: beginmeting ontbreekt.');
            return;
        }
        if (time() < absint($status['time'] ?? 0) + 60) { return; }
        $args = array($id, array('time'=>absint($snapshot['time']), 'hashes'=>$snapshot['hashes']));
        wp_clear_scheduled_hook(self::ABSENCE_CRON, $args);
        self::absence_compare($id, $args[1]);
    }
    /** Reports observed differences, not an attacker identity or exact modification time. */
    public static function absence_compare($user_id, $snapshot) {
        if (!is_array($snapshot) || !isset($snapshot['hashes']) || !is_array($snapshot['hashes'])) { return; }
        $user_id = absint($user_id);
        if (!$user_id || !user_can($user_id, 'manage_options')) { return; }
        // Ignore stale or already completed scheduled events, preventing duplicate logs.
        $stored = get_user_meta($user_id, self::ABSENCE_META, true);
        if (!is_array($stored) || absint($stored['time'] ?? 0) !== absint($snapshot['time'] ?? 0)) { return; }
        $status = get_user_meta($user_id, self::ABSENCE_STATUS, true);
        if (is_array($status) && ($status['state'] ?? '') === 'completed') { return; }
        $current = self::hashes();
        $differences = 0;
        foreach (self::core_files() as $file) {
            $old = $snapshot['hashes'][$file] ?? null;
            $new = $current[$file] ?? null;
            if (is_string($old) && is_string($new) && hash_equals($old, $new)) { continue; }
            if ($old === null && $new === null) { continue; }
            $reason = $new === null ? 'ontbreekt of is niet leesbaar' : ($old === null ? 'was eerder niet leesbaar of ontbrak' : 'inhoud gewijzigd');
            self::record('file', 'Afwezigheidscontrole: ' . $file . ' ' . $reason . ' sinds uitloggen van beheerder (ID ' . $user_id . '). Oorzaak en uitvoerder onbekend.');
            // Alert on a change observed during this absence. A per-file fingerprint
            // limits repeated messages without suppressing a genuinely new change.
            $fingerprint = hash('sha256', $file . '|' . $reason . '|' . (is_string($new) ? $new : 'missing'));
            self::send_alert('absence_file_' . $fingerprint,
                'Bestandswijziging tijdens afwezigheid',
                'Bestand: ' . $file . "\nStatus: " . $reason .
                "\nEr is een verschil vastgesteld sinds het uitloggen van beheerder (ID " . $user_id . ")." .
                "\nOorzaak en uitvoerder zijn onbekend. Controleer of deze wijziging legitiem is.",
                DAY_IN_SECONDS);
            $differences++;
        }
        // One concise completion event per completed comparison; never changes monitored files.
        self::record('scan', 'Afwezigheidscontrole voltooid voor beheerder (ID ' . $user_id . '): ' . ($differences === 0 ? 'geen afwijkingen gevonden in ' . count(self::core_files()) . ' gecontroleerde bestanden.' : $differences . ' afwijking(en) gevonden in ' . count(self::core_files()) . ' gecontroleerde bestanden.'));
        update_user_meta($user_id, self::ABSENCE_STATUS, array('state'=>'completed', 'time'=>time(), 'detail'=>$differences . ' afwijking(en)'));
        $stored = get_user_meta($user_id, self::ABSENCE_META, true);
        if (is_array($stored) && isset($stored['time']) && absint($stored['time']) === absint($snapshot['time'] ?? 0)) { delete_user_meta($user_id, self::ABSENCE_META); }
    }

    public static function scan($source = 'automatisch (WP-Cron)') {
        $started_at = microtime(true);
        $memory_before = memory_get_usage(true);
        $peak_before = memory_get_peak_usage(true);
        try {
        $baseline = get_option(self::BASELINE, array());
        if (!is_array($baseline) || !$baseline) {
            self::set_baseline();
            update_option(self::LAST_SCAN, array('time'=>current_time('mysql'),'status'=>'reference_created','checked'=>0), false);
            self::record('scan', 'Eerste referentie aangemaakt uit de huidige bestanden (' . $source . '); dit is geen bewijs dat ze veilig zijn. Nog geen vergelijking uitgevoerd');
            return;
        }
        $state = get_option(self::FILE_ALERT_STATE, array());
        if (!is_array($state)) { $state = array(); }
        $changed = 0;
        foreach (self::core_files() as $relative) {
            $path = self::monitored_path($relative);
            $exists = is_file($path);
            $readable = $exists && is_readable($path);
            $hash = $readable ? hash_file('sha256', $path) : false;
            $known = array_key_exists($relative, $baseline);
            if (!$exists) {
                $reason = 'ontbreekt';
            } elseif (!$readable || false === $hash) {
                $reason = 'niet leesbaar';
            } elseif (!$known || !is_string($baseline[$relative]) || !preg_match('/^[a-f0-9]{64}$/', $baseline[$relative])) {
                $reason = 'geen geldige referentie beschikbaar';
            } elseif (!hash_equals($baseline[$relative], $hash)) {
                $reason = 'inhoud gewijzigd (SHA-256 wijkt af)';
            } else {
                $reason = null;
            }
            if (null !== $reason) {
                $changed++;
                $fingerprint = hash('sha256', $relative . '|' . $reason . '|' . (is_string($hash) ? $hash : ''));
                if (($state[$relative] ?? '') !== $fingerprint) {
                    self::record('file', ($relative === self::TEST_FILE ? 'Testbestand ' : 'WordPress-kernbestand ') . $reason . ': ' . $relative);
                    self::send_alert('file_' . md5($relative . '|' . $reason . '|' . (string) $hash),
                        ($relative === self::TEST_FILE ? 'Afwijking testbestand' : 'Afwijking WordPress-kernbestand'),
                        'Bestand: ' . $relative . "\nStatus: " . $reason .
                        "\nControleer of dit door een legitieme WordPress-update komt.",
                        DAY_IN_SECONDS);
                    $state[$relative] = $fingerprint;
                }
            } else {
                if (isset($state[$relative])) { self::record('file', 'Eerdere afwijking opgelost: bestand komt weer overeen met de referentie: ' . $relative); }
                unset($state[$relative]);
            }
        }
        update_option(self::FILE_ALERT_STATE, $state, false);
        update_option(self::LAST_SCAN, array('time'=>current_time('mysql'),'status'=>$changed ? 'differences' : 'completed','checked'=>count(self::core_files()),'differences'=>$changed,'source'=>$source), false);
        self::record('scan', 'Controle (' . $source . ') van geselecteerde kernbestanden voltooid: ' . count(self::core_files()) . ' bestanden gecontroleerd, ' . $changed . ' afwijking(en).');
        } finally {
            // Peak is process-wide: the difference is indicative, not exact scan-only RAM.
            update_option(self::LAST_PERFORMANCE, array(
                'time' => current_time('mysql'),
                'duration_ms' => round((microtime(true) - $started_at) * 1000, 1),
                'memory_delta_bytes' => memory_get_usage(true) - $memory_before,
                'peak_increase_bytes' => max(0, memory_get_peak_usage(true) - $peak_before),
            ), false);
        }
    }
    public static function manual_scan() {
        if (!current_user_can('manage_options')) { wp_die('Onvoldoende rechten', '', array('response' => 403)); }
        check_admin_referer('uviar_security_scan');
        self::scan('handmatig');
        wp_safe_redirect(add_query_arg('uviar_notice', 'scanned', admin_url('admin.php?page=uviar-security')));
        exit;
    }
    public static function reset_baseline() {
        if (!current_user_can('manage_options')) { wp_die('Onvoldoende rechten', '', array('response' => 403)); }
        check_admin_referer('uviar_security_reset');
        self::set_baseline();
        delete_option(self::FILE_ALERT_STATE);
        self::record('scan', 'Gecontroleerde bestandsinhoud door beheerder als nieuwe referentie vertrouwd; eerdere afwijkingen daarmee geaccepteerd.');
        wp_safe_redirect(add_query_arg('uviar_notice', 'reset', admin_url('admin.php?page=uviar-security')));
        exit;
    }
    public static function welcome_done() {
        if (!current_user_can('manage_options')) { wp_die('Geen toegang.'); }
        check_admin_referer('uviar_security_welcome_done');
        update_option(self::WELCOME_SEEN, 'yes', false);
        wp_safe_redirect(admin_url('admin.php?page=uviar-security'));
        exit;
    }
    public static function menu() {
        add_menu_page('UVIAR Security', 'UVIAR Security', 'manage_options', 'uviar-security', array(__CLASS__, 'page'), 'dashicons-shield-alt', 58);
    }
    public static function enqueue_assets($hook_suffix) {
        if ('toplevel_page_uviar-security' !== $hook_suffix || !current_user_can('manage_options')) { return; }
        wp_enqueue_style('uviar-security-admin', plugin_dir_url(UVIAR_SECURITY_PATH . 'uviar-security.php') . 'assets/admin.css', array(), UVIAR_SECURITY_VERSION);
        wp_enqueue_script('uviar-security-admin', plugin_dir_url(UVIAR_SECURITY_PATH . 'uviar-security.php') . 'assets/admin.js', array(), UVIAR_SECURITY_VERSION, true);
    }
    private static function display_message($message) {
        $translations = array(
            'Selected core-file scan completed' => 'Controle van geselecteerde kernbestanden voltooid',
            'File baseline reset by an administrator' => 'Referentie voor bestanden opnieuw ingesteld door beheerder',
            'Initial file baseline created' => 'Eerste referentie voor kernbestanden aangemaakt',
        );
        if (isset($translations[$message])) { return $translations[$message]; }
        $prefix = 'Selected WordPress core file changed or unavailable: ';
        if (0 === strpos($message, $prefix)) { return 'WordPress-kernbestand gewijzigd of niet beschikbaar: ' . substr($message, strlen($prefix)); }
        return $message;
    }
    public static function page() {
        if (!current_user_can('manage_options')) { return; }
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only welcome-screen display flag; no state is changed.
        if ('yes' !== get_option(self::WELCOME_SEEN, 'no') && !isset($_GET['uviar_skip_welcome'])) {
            echo '<div class="wrap" style="max-width:800px"><div style="background:#171717;color:#e9c779;padding:28px;border-radius:12px;margin-top:22px"><h1 style="color:#e9c779;letter-spacing:3px">U V I A R SECURITY</h1><p style="color:#fff;font-size:16px">Welkom bij je beveiligingsmonitor.</p></div>';
            echo '<div style="background:#fff;padding:25px;margin-top:16px;border:1px solid #ddd;border-radius:10px"><h2>Wat doet de plugin?</h2><p>Registreert mislukte inlogpogingen, wijzigingen in beheerdersrechten en geselecteerde WordPress-kernbestanden.</p><h2>Standaardinstellingen</h2><p>5 mislukte pogingen binnen 10 minuten; 60 minuten afkoeltijd. Maximaal 150 gebeurtenissen, met automatische opschoning na 30 dagen.</p><p><strong>E-mailwaarschuwingen staan standaard uit.</strong> Je kunt ze op het dashboard inschakelen.</p><p>De plugin monitort alleen en blokkeert geen inlogpogingen. Hij garandeert geen volledige bescherming.</p>';
            echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '"><input type="hidden" name="action" value="uviar_security_welcome_done">';
            wp_nonce_field('uviar_security_welcome_done');
            submit_button('Naar beveiligingsdashboard', 'primary', 'submit', false);
            echo '</form></div></div>';
            return;
        }

        $events = self::prune_events();
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only dashboard filter.
        $filter = isset($_GET['uviar_filter']) ? sanitize_key(wp_unslash($_GET['uviar_filter'])) : 'all';
        if (!in_array($filter, array('all', 'login', 'admin', 'file', 'scan'), true)) { $filter = 'all'; }
        $logins = 0; $admins = 0; $files = 0; $today_count = 0;
        $today = wp_date('Y-m-d');
        foreach ($events as $event) {
            if (isset($event['time']) && substr(self::event_time($event), 0, 10) === $today && in_array(($event['type'] ?? ''), array('login', 'admin', 'file'), true)) { $today_count++; }
            if (($event['type'] ?? '') === 'login') { $logins++; }
            if (($event['type'] ?? '') === 'admin') { $admins++; }
            if (($event['type'] ?? '') === 'file') { $files++; }
        }
        $alerts_enabled = 'yes' === get_option(self::EMAIL_ALERTS, 'no');
        $last_alert = get_option(self::LAST_ALERT, array());
        if (!is_array($last_alert)) { $last_alert = array(); }
        // UVIAR CSS is loaded through wp_enqueue_style().
        echo '<div class="wrap uviar-security-wrap">';
        echo '<div class="uviar-security-hero"><h1>U V I A R &nbsp; SECURITY <small style="font-size:13px;color:#d8c399">v' . esc_html(UVIAR_SECURITY_VERSION) . '</small></h1><p>Beveiligingsdashboard voor je WordPress-website</p></div>';
        // phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only status notice after a nonce-protected admin-post action.
        if (isset($_GET['uviar_notice']) && in_array(sanitize_key(wp_unslash($_GET['uviar_notice'])), array('scanned', 'reset', 'saved', 'mail_sent', 'mail_failed', 'cleared', 'email_verified', 'email_invalid', 'email_pending', 'email_send_failed', 'email_bad_address'), true)) {
            echo '<div role="status" class="uviar-security-feedback uviar-security-feedback-' . (sanitize_key(wp_unslash($_GET['uviar_notice'])) === 'mail_failed' || in_array(sanitize_key(wp_unslash($_GET['uviar_notice'])), array('email_send_failed','email_bad_address','email_invalid'), true) ? 'error' : 'success') . '"><p>' . (sanitize_key(wp_unslash($_GET['uviar_notice'])) === 'mail_sent' ? 'Testmail aangeboden aan de mailserver. Controleer ook spam; aflevering is niet gegarandeerd.' : (sanitize_key(wp_unslash($_GET['uviar_notice'])) === 'mail_failed' ? 'WordPress kon de testmail niet aanbieden. Controleer de mailinstellingen.' : (sanitize_key(wp_unslash($_GET['uviar_notice'])) === 'email_verified' ? 'Meldingsadres bevestigd.' : (sanitize_key(wp_unslash($_GET['uviar_notice'])) === 'email_invalid' ? 'Bevestigingslink ongeldig of verlopen.' : (sanitize_key(wp_unslash($_GET['uviar_notice'])) === 'email_pending' ? 'Bevestigingsmail aangevraagd. Controleer het nieuwe adres en bevestig via de link; tot die tijd blijft het oude adres actief.' : (sanitize_key(wp_unslash($_GET['uviar_notice'])) === 'email_send_failed' ? 'Bevestigingsmail kon niet worden aangeboden aan de mailserver. Het meldingsadres is niet gewijzigd.' : (sanitize_key(wp_unslash($_GET['uviar_notice'])) === 'email_bad_address' ? 'Vul een geldig e-mailadres in.' : 'Actie uitgevoerd.'))))))) . '</p></div>';
        }
        // phpcs:enable WordPress.Security.NonceVerification.Recommended
        echo '<nav class="uviar-security-tabs" aria-label="Beveiligingsdashboard"><button type="button" class="uviar-security-tab" data-uv-tab="overview" aria-selected="true">Overzicht</button><button type="button" class="uviar-security-tab" data-uv-tab="events" aria-selected="false">Logboek</button><button type="button" class="uviar-security-tab" data-uv-tab="scans" aria-selected="false">Scans</button><button type="button" class="uviar-security-tab" data-uv-tab="settings" aria-selected="false">Instellingen</button><button type="button" class="uviar-security-tab" data-uv-tab="help" aria-selected="false">Handleiding</button></nav>';
        self::render_overview($events, $alerts_enabled, $last_alert, $today_count);
        self::render_scan_page($events);
        self::render_help_page();
        echo '<section class="uviar-security-panel" data-uv-panel="settings" aria-label="Instellingen" hidden>';
        echo '<div class="uvsettings"><nav class="uvsettings-nav" aria-label="Instellingencategorieën">';
        foreach (array('general'=>'Algemeen','login'=>'Inlogbeveiliging','users'=>'Gebruikers','files'=>'Bestandscontrole','scans'=>'Scans','alerts'=>'Meldingen','logs'=>'Logboek','performance'=>'Prestaties','advanced'=>'Geavanceerd') as $id=>$label) {
            echo '<button type="button" class="uvsettings-link" data-uv-settings-link="'.esc_attr($id).'" aria-selected="'.($id==='general'?'true':'false').'">'.esc_html($label).'</button>';
        }
        echo '</nav><div class="uvsettings-content">';
        echo '<form id="uvsettings-form" method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="uviar_security_settings">';
        wp_nonce_field('uviar_security_settings');
        echo '<input type="hidden" name="email_alerts_present" value="1">';
        echo '<div class="uvsettings-pane" data-uv-settings-pane="general"><h2>⚙ Algemene instellingen</h2><p>UVIAR Security signaleert en waarschuwt. De plugin blokkeert geen bezoekers en herstelt geen bestanden.</p>';
        echo '<div class="uvsettings-item"><div><strong>Monitorstatus</strong><p>De beveiligingsmonitor is actief zolang de WordPress-plugin geactiveerd is.</p></div><span class="uvsettings-status">● Actief</span></div>';
        echo '<div class="uvsettings-item"><div><strong>Beveiligingsniveau</strong><p>Geen fictieve beveiligingsscore: de huidige versie heeft geen instelbare scanprofielen.</p></div><span>Standaard</span></div>';
        echo '<div class="uvsettings-item"><div><strong>Dashboardweergave</strong><p>De huidige dashboardonderdelen zijn vast ingesteld. Aanpasbare widgets kunnen later worden toegevoegd.</p></div><span>Standaard</span></div></div>';
        echo '<div class="uvsettings-pane" data-uv-settings-pane="login" hidden><h2>♙ Inlogbeveiliging</h2><p>Stel in wanneer een waarschuwing voor mislukte inlogpogingen wordt verstuurd. Er worden geen accounts geblokkeerd.</p>';
        echo '<div class="uvsettings-item"><label for="uviar-threshold"><strong>Waarschuwing na aantal pogingen</strong> <span class="uv-help-tip" tabindex="0" role="note" title="Het aantal mislukte inlogpogingen voordat een drempelmelding kan ontstaan." aria-label="Uitleg: Het aantal mislukte inlogpogingen voordat een drempelmelding kan ontstaan.">ⓘ</span><p>Van 2 tot 30 mislukte pogingen.</p></label><input id="uviar-threshold" type="number" min="2" max="30" name="login_threshold" value="'.esc_attr((string) self::setting_int(self::LOGIN_THRESHOLD,5,2,30)).'" required></div>';
        echo '<div class="uvsettings-item"><label for="uviar-window"><strong>Meetperiode (minuten)</strong> <span class="uv-help-tip" tabindex="0" role="note" title="Binnen deze periode worden de mislukte inlogpogingen geteld." aria-label="Uitleg: Binnen deze periode worden de mislukte inlogpogingen geteld.">ⓘ</span><p>Van 1 tot 60 minuten.</p></label><input id="uviar-window" type="number" min="1" max="60" name="login_window" value="'.esc_attr((string) self::setting_int(self::LOGIN_WINDOW,10,1,60)).'" required></div>';
        echo '<div class="uvsettings-item"><label for="uviar-cooldown"><strong>Afkoelperiode voor meldingen (minuten)</strong> <span class="uv-help-tip" tabindex="0" role="note" title="Beperkt herhaalde meldingen; blokkeert geen inlogpogingen." aria-label="Uitleg: Beperkt herhaalde meldingen; blokkeert geen inlogpogingen.">ⓘ</span><p>Beperkt herhaalde waarschuwingen, geen inlogpogingen.</p></label><input id="uviar-cooldown" type="number" min="5" max="1440" name="login_cooldown" value="'.esc_attr((string) self::setting_int(self::LOGIN_COOLDOWN,60,5,1440)).'" required></div></div>';
        echo '<div class="uvsettings-pane" data-uv-settings-pane="users" hidden><h2>♙ Gebruikers</h2><p>De plugin registreert relevante beheerderswijzigingen. Er worden geen gebruikersrechten automatisch aangepast.</p><div class="uvsettings-item"><div><strong>Beheerdersmonitor</strong><p>De bestaande gebruikersmonitor blijft actief.</p></div><span class="uvsettings-status">● Actief</span></div></div>';
        echo '<div class="uvsettings-pane" data-uv-settings-pane="files" hidden><h2>▤ Bestandscontrole</h2><p>Vier geselecteerde WordPress-kernbestanden worden op wijzigingen gecontroleerd. Dit is geen volledige malwarescan.</p><div class="uvsettings-item"><div><strong>Geselecteerde kernbestanden</strong><p>'.esc_html(implode(', ',self::core_files())).'</p></div><span>4 bestanden</span></div><p>Een nieuwe referentie instellen mag alleen na controle van de bestanden.</p></div>';
        $next_daily_scan = wp_next_scheduled(self::CRON);
        $scan_status = $next_daily_scan ? '● Ingepland' : '⚠ Niet ingepland';
        $scan_detail = $next_daily_scan
            ? 'Volgende geplande start: ' . wp_date('d-m-Y H:i', $next_daily_scan) . ' (tijdzone van WordPress). WP-Cron kan later uitvoeren.'
            : 'Er is geen dagelijkse WP-Cron-taak gevonden. De automatische scan wordt mogelijk niet uitgevoerd. Deactiveer en activeer de plugin opnieuw om de planning te herstellen.';
        echo '<div class="uvsettings-pane" data-uv-settings-pane="scans" hidden><h2>↻ Scans</h2><p>Bestandscontrole draait dagelijks via WP-Cron. Het exacte tijdstip is niet gegarandeerd: WP-Cron is afhankelijk van websiteactiviteit.</p><div class="uvsettings-item"><div><strong>Automatische bestandscontrole</strong><p>Dagelijkse controle van de geselecteerde kernbestanden.</p><p>' . esc_html($scan_detail) . '</p></div><span class="uvsettings-status">' . esc_html($scan_status) . '</span></div><p>Tijdzone: '.esc_html(wp_timezone_string()).'. Voor een handmatige controle gebruik je de knop onderaan deze pagina.</p></div>';
        $pending_address = get_option(self::PENDING_EMAIL, array());
        $pending_valid = is_array($pending_address) && is_email($pending_address['email'] ?? '') && !empty($pending_address['expires']) && time() <= (int) $pending_address['expires'];
        $display_address = $pending_valid ? $pending_address['email'] : self::recipient();
        echo '<div class="uvsettings-pane" data-uv-settings-pane="alerts" hidden><h2>✉ Meldingen</h2><p>Waarschuwingen gaan naar het geverifieerde meldingsadres, of anders naar het WordPress-beheeradres. Aflevering is niet gegarandeerd.</p><div class="uvsettings-item"><label for="uvsettings-alerts"><strong>E-mailwaarschuwingen</strong><p>Bij verdachte inlogpogingen, beheerderswijzigingen en relevante bestandswijzigingen.</p></label><input id="uvsettings-alerts" type="checkbox" name="email_alerts" value="yes" '.checked(get_option(self::EMAIL_ALERTS,'no'),'yes',false).'></div><div class="uvsettings-item"><label for="uv-alert-email"><strong>Meldingsadres</strong><p>Actief adres: '.esc_html(self::recipient()).'</p>'.($pending_valid ? '<p><strong>Wacht op bevestiging:</strong> '.esc_html($pending_address['email']).' (tot '.esc_html(wp_date('d-m-Y H:i', (int) $pending_address['expires'])).'). Controleer de inbox van dit adres.</p>' : '').'</label><input id="uv-alert-email" type="email" name="alert_email" value="'.esc_attr($display_address).'" autocomplete="email"></div><p>Een nieuw adres wordt pas actief na bevestiging via de link in de e-mail. Testmail gaat naar het actieve adres.</p></div>';
        echo '<div class="uvsettings-pane" data-uv-settings-pane="logs" hidden><h2>☷ Logboek</h2><p>Loggegevens worden automatisch beperkt om de database klein te houden.</p><div class="uvsettings-item"><div><strong>Bewaartermijn</strong><p>Oudere gebeurtenissen worden automatisch opgeruimd.</p></div><span>30 dagen</span></div><div class="uvsettings-item"><div><strong>Maximaal aantal gebeurtenissen</strong><p>Het logboek bewaart maximaal dit aantal meldingen.</p></div><span>150</span></div><p>Gebruik het tabblad Logboek om gebeurtenissen te zoeken, exporteren of wissen.</p></div>';
        $perf = get_option(self::LAST_PERFORMANCE, array());
        echo '<div class="uvsettings-pane" data-uv-settings-pane="performance" hidden><h2>↗ Prestaties</h2><p>De plugin bewaart een begrensd logboek en gebruikt WP-Cron voor de geplande bestandscontrole.</p>';
        if (is_array($perf) && isset($perf['duration_ms'], $perf['peak_increase_bytes'], $perf['time'])) {
            echo '<div class="uvsettings-item"><div><strong>Laatste bestandsscan</strong><p>Gemeten op: ' . esc_html($perf['time']) . ' (WordPress-tijdzone)</p><p>Uitvoeringstijd: <strong>' . esc_html(number_format_i18n((float) $perf['duration_ms'], 1)) . ' ms</strong></p><p>Extra piekgeheugen tijdens de scan: <strong>' . esc_html(size_format((int) $perf['peak_increase_bytes'])) . '</strong></p><p>Geheugenverschil na afloop: <strong>' . esc_html(size_format(abs((int) ($perf['memory_delta_bytes'] ?? 0)))) . '</strong> (' . (((int) ($perf['memory_delta_bytes'] ?? 0)) < 0 ? 'afname' : 'toename of gelijk') . ')</p><p>Let op: piekgeheugen geldt voor het hele PHP-verzoek. Een waarde van 0 betekent niet dat de scan geen geheugen gebruikte. Dit is geen meting van totale serverbelasting.</p></div></div>';
        } else {
            echo '<div class="uvsettings-item"><div><strong>Laatste bestandsscan</strong><p>Nog geen prestatiemeting beschikbaar. Voer een handmatige scan uit.</p></div><span>Niet gemeten</span></div>';
        }
        echo '</div>';
        echo '<div class="uvsettings-pane" data-uv-settings-pane="advanced" hidden><h2>☷ Geavanceerd</h2><p>Gevoelige acties worden apart bevestigd. UVIAR Security past bestanden nooit automatisch aan.</p><p>Referentie opnieuw vastleggen betekent dat de huidige bestandsinhoud als uitgangspunt wordt genomen. Doe dit niet voordat je wijzigingen hebt gecontroleerd.</p></div>';
        echo '<div class="uvsettings-footer" data-uv-editable-only><span>Wijzigingen worden pas toegepast na opslaan.</span><button type="submit" class="button button-primary">Instellingen opslaan</button></div></form>';
        echo '<div class="uvsettings-tools" data-uv-tools="alerts" hidden><h3>Test e-mailverzending</h3><form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="uviar_security_test_mail">';
        wp_nonce_field('uviar_security_test_mail'); submit_button('Verstuur testmail','secondary','submit',false); echo '</form></div>';
        echo '<div class="uvsettings-tools" data-uv-tools="files" hidden><h3>Bestandsreferentie</h3><form method="post" action="'.esc_url(admin_url('admin-post.php')).'" onsubmit="return confirm(\'Alleen doorgaan als je de wijzigingen hebt gecontroleerd. Referentie opnieuw vastleggen?\');"><input type="hidden" name="action" value="uviar_security_reset">';
        wp_nonce_field('uviar_security_reset'); echo '<p><label><input type="checkbox" required> Ik heb de bestanden gecontroleerd en begrijp dat de huidige inhoud de nieuwe referentie wordt.</label></p>'; submit_button('Huidige bestanden vertrouwen / referentie herstellen','secondary','submit',false); echo '</form></div>';
        echo '<div class="uvsettings-tools" data-uv-tools="scans" hidden><h3>Handmatige controle</h3><form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="uviar_security_scan">';
        wp_nonce_field('uviar_security_scan'); submit_button('Nu scannen','secondary','submit',false); echo '</form></div>';
        echo '</div></div>';
        // UVIAR CSS is loaded through wp_enqueue_style().
        // UVIAR JavaScript is loaded through wp_enqueue_script().
        echo '</section><section class="uviar-security-panel" data-uv-panel="events" aria-label="Logboek" hidden>';
        self::render_logbook($events);
        echo '</section></div>';
        // UVIAR JavaScript is loaded through wp_enqueue_script().
    }

    private static function render_help_page() {
        $sections = array(
            'Starten' => array(
                array('Wat doet UVIAR Security?', 'De plugin registreert bepaalde inlogpogingen, gebruikersgebeurtenissen en wijzigingen aan vier geselecteerde WordPress-kernbestanden. Hij waarschuwt, maar blokkeert geen accounts en herstelt geen bestanden.'),
                array('Wat betekent monitor actief?', 'De plugin is geactiveerd. Dat betekent niet dat elke mogelijke dreiging wordt herkend of dat alle meldingen worden afgeleverd.'),
                array('Wat is het beveiligingsniveau?', 'Standaard is een beschrijving, geen gemeten veiligheidsscore. Er zijn momenteel geen instelbare scanprofielen.'),
            ),
            'Inlogbeveiliging' => array(
                array('Wat is een mislukte inlogpoging?', 'Een poging om in te loggen waarbij WordPress de ingevoerde gegevens afwijst.'),
                array('Wat is de waarschuwingsdrempel?', 'Het aantal mislukte pogingen dat nodig is voordat een drempelmelding kan ontstaan. Instelbaar van 2 tot 30.'),
                array('Wat is de meetperiode?', 'Het tijdvenster waarin mislukte pogingen worden geteld. Bijvoorbeeld vijf pogingen binnen vijf minuten. Instelbaar van 1 tot 60 minuten.'),
                array('Wat is de afkoelperiode?', 'Voorbeeld: je ontvangt om 14:00 een inlogwaarschuwing. Bij 60 minuten afkoeltijd worden herhaalde meldingen van hetzelfde type tijdelijk beperkt. Vanaf 15:00 kan weer een nieuwe melding volgen als aan de voorwaarden is voldaan. Inloggen wordt niet geblokkeerd. Instelbaar van 5 tot 1440 minuten.'),
                array('Blokkeert de plugin verdachte bezoekers?', 'Nee. De huidige versie signaleert en waarschuwt, maar voert geen automatische blokkade uit.'),
            ),
            'Gebruikers' => array(
                array('Wat is de beheerdersmonitor?', 'Deze registreert relevante wijzigingen aan gebruikers en beheerders. Hij past gebruikersrechten niet zelf aan.'),
                array('Wat als er onverwacht een beheerder verschijnt?', 'Controleer direct de gebruikerslijst van WordPress en onderzoek wie het account heeft aangemaakt. Wijzig zo nodig zelf de toegangsrechten.'),
            ),
            'Bestandscontrole' => array(
                array('Welke bestanden worden gecontroleerd?', 'wp-login.php, wp-settings.php, wp-load.php en wp-includes/version.php. Dit zijn vier geselecteerde WordPress-kernbestanden.'),
                array('Wat is een bestandsreferentie?', 'Een eerder vastgelegde uitgangssituatie waarmee de huidige bestandsinhoud wordt vergeleken. De eerste referentie is geen bewijs dat bestanden veilig zijn.'),
                array('Wat betekent een afwijking?', 'Een geselecteerd bestand is gewijzigd of niet beschikbaar. Dat kan ook door een legitieme update komen. Onderzoek eerst de oorzaak.'),
                array('Wanneer mag ik de referentie herstellen?', 'Alleen nadat je de actuele bestanden hebt gecontroleerd en vertrouwt. Anders kun je een ongewenste wijziging als normaal vastleggen.'),
                array('Is dit een volledige malwarescan?', 'Nee. De controle is beperkt tot vier geselecteerde kernbestanden en kan andere schadelijke bestanden missen.'),
            ),
            'Scans en afwezigheidscontrole' => array(
                array('Wat is een handmatige scan?', 'Een controle die je zelf start via de knop Nu scannen.'),
                array('Wat is WP-Cron?', 'Het taakplanningssysteem van WordPress. Geplande taken worden doorgaans gestart door websiteverkeer, waardoor de uitvoering later kan plaatsvinden dan gepland.'),
                array('Wat is de automatische bestandscontrole?', 'Een geplande dagelijkse controle van de geselecteerde kernbestanden via WP-Cron.'),
                array('Wat is afwezigheidscontrole?', 'Een controle van geselecteerde bestanden rond een periode waarin een beheerder is uitgelogd. Een melding dat inplannen niet lukte betekent dat je niet op die controle kunt vertrouwen.'),
            ),
            'Meldingen' => array(
                array('Wanneer krijg ik een e-mail?', 'Als e-mailwaarschuwingen ingeschakeld zijn en een ondersteunde gebeurtenis de meldingsvoorwaarden bereikt. Bezorging is niet gegarandeerd.'),
                array('Waarom komt er geen e-mail?', 'Controleer of e-mailmeldingen aan staan, het beheeradres klopt en de mail niet in spam staat. Gebruik Test e-mailverzending.'),
                array('Wat doet de testmail?', 'Deze test of WordPress een testbericht aan de mailserver kan aanbieden. Het bewijst niet dat iedere toekomstige melding aankomt.'),
            ),
            'Logboek' => array(
                array('Wat betekenen de niveaus?', 'Informatie beschrijft een geregistreerde gebeurtenis. Waarschuwing vraagt extra aandacht, maar bewijst op zichzelf geen aanval.'),
                array('Hoe zoek en filter ik?', 'Gebruik het zoekveld en de filters voor niveau, gebeurtenistype en datum. Klik op Toepassen; Wissen zet de filters terug.'),
                array('Hoe bekijk ik details?', 'Klik op een gebeurtenis of op Bekijken om de geregistreerde toelichting en het advies te lezen.'),
                array('Wat betekent 30 dagen en 150 gebeurtenissen?', 'De huidige logboeklimieten zijn maximaal 30 dagen en maximaal 150 gebeurtenissen. Oudere registraties kunnen automatisch verdwijnen. Exporteer tijdig wat je wilt bewaren.'),
            ),
            'Prestaties en geavanceerd' => array(
                array('Hoeveel serverbelasting veroorzaakt de plugin?', 'Er is nog geen betrouwbare meting beschikbaar. De plugin beperkt het logboek en controleert een kleine selectie bestanden.'),
                array('Wat betekent huidige bestanden vertrouwen?', 'Voorbeeld: na een legitieme WordPress-update kan een gecontroleerd bestand anders zijn. Onderzoek eerst of de wijziging echt van de update komt. Pas daarna kun je de huidige bestanden als nieuwe referentie vastleggen. Bij twijfel niet doen.'),
                array('Wat moet ik doen bij een verdachte wijziging?', 'Controleer recente updates, bekijk de betreffende bestanden via een vertrouwde beheerroute en maak zo nodig een back-up. Vertrouw de nieuwe referentie niet voordat de oorzaak duidelijk is.'),
            ),
        );
        echo '<section class="uviar-security-panel uvhelp" data-uv-panel="help" aria-label="Handleiding" hidden><div class="uviar-security-section"><h2>📖 Handleiding &amp; Uitleg</h2><p>Uitleg bij de functies van UVIAR Security. Deze plugin signaleert en waarschuwt; hij garandeert geen volledige beveiliging.</p><label for="uvhelp-search"><strong>Zoek in de handleiding</strong></label><input type="search" id="uvhelp-search" placeholder="Bijvoorbeeld: afkoelperiode, WP-Cron..." aria-label="Zoek in de handleiding"><p id="uvhelp-empty" hidden>Geen uitleg gevonden. Probeer een ander zoekwoord.</p>';
        foreach ($sections as $title => $items) {
            echo '<div class="uvhelp-group"><h3>'.esc_html($title).'</h3>';
            foreach ($items as $item) {
                echo '<details class="uvhelp-entry"><summary>'.esc_html($item[0]).'</summary><p>'.esc_html($item[1]).'</p></details>';
            }
            echo '</div>';
        }
        echo '<p class="uvhelp-foot">Kom je er niet uit? Controleer eerst het logboek en gebruik daarna de testmail of een handmatige scan. Een waarschuwing is geen bewijs van een hack.</p></div>';
        // UVIAR CSS is loaded through wp_enqueue_style().
        echo '</section>';
    }

    private static function render_scan_page($events) {
        $files = self::core_files();
        $scan_events = array_values(array_filter($events, function($event) { return ($event['type'] ?? '') === 'scan' || ($event['type'] ?? '') === 'file'; }));
        echo '<section class="uviar-security-panel" data-uv-panel="scans" aria-label="Scans" hidden><div class="uvscan">';
        echo '<header class="uvscan-head"><div><h2>◉ Scans</h2><p>Controleer wijzigingen in geselecteerde WordPress-kernbestanden.</p></div><span class="uvscan-badge">Bestandsmonitor · 4 kernbestanden</span></header>';
        $last_result = get_option(self::LAST_SCAN, array());
        if (is_array($last_result) && !empty($last_result['time'])) {
            echo '<p><strong>Laatste scan:</strong> '.esc_html($last_result['time']).' · '.esc_html((string)($last_result['checked'] ?? 0)).' bestanden · '.esc_html((string)($last_result['differences'] ?? 0)).' afwijkingen. '.(($last_result['status'] ?? '') === 'reference_created' ? 'Referentie aangemaakt; nog geen vergelijking.' : '').'</p>';
        }
        $absence_state = get_user_meta(get_current_user_id(), self::ABSENCE_STATUS, true);
        if (is_array($absence_state)) {
            $absence_label = (string) ($absence_state['state'] ?? 'onbekend');
            $absence_detail = (string) ($absence_state['detail'] ?? '');
            $absence_count = isset($absence_state['differences']) ? absint($absence_state['differences']) : null;
            // Older versions only saved a textual count; support existing installations.
            if (null === $absence_count && preg_match('/^(\d+) afwijking/', $absence_detail, $matches)) {
                $absence_count = absint($matches[1]);
            }
            echo '<p><strong>Laatste afwezigheidscontrole (historisch resultaat):</strong> ' . esc_html($absence_label . ' · ' . $absence_detail) . '</p>';
            $last_scan_time = is_array($last_result) ? strtotime((string) ($last_result['time'] ?? '')) : false;
            $absence_time = absint($absence_state['time'] ?? 0);
            if ('completed' === $absence_label && $absence_count > 0 && $last_scan_time && $last_scan_time >= $absence_time && isset($last_result['differences']) && 0 === (int) $last_result['differences'] && 'completed' === ($last_result['status'] ?? '')) {
                echo '<p><strong>Huidige beoordeling:</strong> De latere bestandscontrole vond 0 afwijkingen ten opzichte van de opgeslagen referentie. De eerdere afwezigheidsmelding blijft als geschiedenis bestaan; de oorspronkelijke wijziging is hiermee niet automatisch verklaard.</p>';
            } elseif ('completed' === $absence_label && $absence_count > 0) {
                echo '<p><strong>Huidige beoordeling:</strong> Dit is een eerdere detectie, geen bewijs dat de afwijking nog aanwezig is. Voer een nieuwe bestandscontrole uit en beoordeel de oorzaak.</p>';
            }
        } else {
            echo '<p><strong>Afwezigheidscontrole:</strong> Geen eerdere controle geregistreerd; log eerst expliciet uit via WordPress.</p>';
        }
        echo '<div class="uvscan-grid"><div class="uvscan-choice"><span class="uvscan-symbol">▣</span><h3>Snelle bestandscontrole</h3><p>Vergelijkt de huidige inhoud van vier belangrijke WordPress-bestanden met de eerder opgeslagen referentie.</p><span class="uvscan-label">Beschikbaar</span></div>';
        echo '<div class="uvscan-choice uvscan-disabled"><span class="uvscan-symbol">▤</span><h3>Volledige scan</h3><p>Een controle van alle WordPress-, plugin- en themabestanden is nog niet beschikbaar.</p><span class="uvscan-label">Nog niet beschikbaar</span></div>';
        echo '<div class="uvscan-choice uvscan-disabled"><span class="uvscan-symbol">◈</span><h3>Plugin- en themascan</h3><p>Gerichte controle van plugins en thema’s is nog niet geïmplementeerd.</p><span class="uvscan-label">Nog niet beschikbaar</span></div></div>';
        echo '<div class="uvscan-actions"><form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="uviar_security_scan">';
        wp_nonce_field('uviar_security_scan');
        echo '<button class="uvscan-primary" type="submit">▷ Nu bestandscontrole uitvoeren</button></form>';
        echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'" onsubmit="return confirm(\'Alleen doorgaan als je de bestanden hebt gecontroleerd. Nieuwe referentie opslaan?\');"><input type="hidden" name="action" value="uviar_security_reset">';
        wp_nonce_field('uviar_security_reset');
        echo '<button class="uvscan-secondary" type="submit">↻ Referentie opnieuw vastleggen</button></form></div>';
        echo '<div class="uvscan-bottom"><article class="uvscan-panel"><h3>Gecontroleerde bestanden</h3><p>De dagelijkse controle loopt via WP-Cron. Het precieze tijdstip kan afwijken.</p><ul>';
        foreach ($files as $file) { echo '<li><span>✓</span> <code>'.esc_html($file).'</code></li>'; }
        echo '</ul><p class="uvscan-caution">Deze controle detecteert alleen verschillen met de referentie. Geen afwijking betekent niet dat de website volledig veilig is.</p></article>';
        echo '<article class="uvscan-panel"><h3>Recente scan- en bestandsmeldingen</h3>';
        if (!$scan_events) { echo '<p>Er zijn nog geen scanmeldingen opgeslagen.</p>'; }
        else { echo '<div class="uvscan-history">'; foreach (array_slice($scan_events,0,6) as $event) { echo '<div class="uvscan-event"><strong>'.esc_html(self::event_time($event)).'</strong><span>'.esc_html(self::display_message($event['message']??'')).'</span></div>'; } echo '</div>'; }
        echo '<p>Details en filters vind je in het tabblad Logboek.</p></article></div>';
        echo '<p class="uvscan-caution">UVIAR Security signaleert en waarschuwt. De plugin herstelt, blokkeert of wijzigt geen websitebestanden. Alleen bij het handmatig vernieuwen van de referentie worden nieuwe controlewaarden opgeslagen.</p></div>';
        echo '</section>';
    }
    private static function event_level($event) {
        $type = $event['type'] ?? '';
        $message = strtolower((string) ($event['message'] ?? ''));
        if ($type === 'file' && strpos($message, 'eerdere afwijking opgelost') !== false) { return 'info'; }
        if ($type === 'file' && (strpos($message, 'gewijzigd') !== false || strpos($message, 'changed') !== false || strpos($message, 'onbekend') !== false)) { return 'critical'; }
        if (in_array($type, array('login','admin','file'), true)) { return 'warning'; }
        return 'info';
    }
    private static function event_title($event) {
        $type = $event['type'] ?? '';
        return array('login'=>'Inlogactiviteit','admin'=>'Beheerderswijziging','file'=>'Bestandscontrole','scan'=>'Scan uitgevoerd','update'=>'Update geregistreerd','test'=>'Testmelding')[$type] ?? 'Gebeurtenis';
    }
    private static function event_advice($event) {
        switch ($event['type'] ?? '') {
            case 'file': return 'Controleer of er recent een legitieme update of bestandswijziging is geweest. Vergelijk bij twijfel met een betrouwbare originele versie. Een wijziging is niet automatisch een aanval.';
            case 'login': return 'Controleer of de pogingen verwacht waren. Gebruik sterke unieke wachtwoorden en tweestapsverificatie.';
            case 'admin': return 'Controleer in WordPress > Gebruikers of deze wijziging door jou is toegestaan.';
            case 'update': return 'Controleer of de update verwacht was. Een geregistreerde update bewijst niet dat bestanden veilig zijn.';
            default: return 'Dit is een geregistreerde gebeurtenis. Bekijk de details en bepaal zelf of verdere controle nodig is.';
        }
    }
    private static function render_logbook($events) {
        $counts = array('critical'=>0,'warning'=>0,'info'=>0);
        foreach ($events as $event) { $counts[self::event_level($event)]++; }
        // Server-side fallback: filters work even when dashboard JavaScript fails.
        // phpcs:disable WordPress.Security.NonceVerification.Recommended -- GET values only filter and render log entries; no mutations.
        $uv_q = isset($_GET['uvlog_q']) ? sanitize_text_field(wp_unslash($_GET['uvlog_q'])) : '';
        $uv_level = isset($_GET['uvlog_level']) ? sanitize_key(wp_unslash($_GET['uvlog_level'])) : '';
        $uv_type = isset($_GET['uvlog_type']) ? sanitize_key(wp_unslash($_GET['uvlog_type'])) : '';
        $uv_days = isset($_GET['uvlog_days']) ? absint($_GET['uvlog_days']) : 0;
        if (!in_array($uv_level, array('', 'critical', 'warning', 'info'), true)) $uv_level = '';
        if (!in_array($uv_type, array('', 'login', 'admin', 'file', 'scan', 'update', 'test'), true)) $uv_type = '';
        if (!in_array($uv_days, array(0, 1, 7, 30), true)) $uv_days = 0;
        $uv_all_events = $events;
        $events = array_values(array_filter($events, static function($e) use ($uv_q, $uv_level, $uv_type, $uv_days) {
            if ($uv_level && self::event_level($e) !== $uv_level) return false;
            if ($uv_type && ($e['type'] ?? '') !== $uv_type) return false;
            if ($uv_q && stripos(self::event_title($e).' '.self::display_message($e['message'] ?? '').' '.($e['time'] ?? ''), $uv_q) === false) return false;
            if ($uv_days) {
                try { $stamp = (new DateTimeImmutable((string)($e['time'] ?? ''), wp_timezone()))->getTimestamp(); }
                catch (Exception $ex) { return false; }
                if ($stamp < time() - $uv_days * DAY_IN_SECONDS) return false;
            }
            return true;
        }));
        echo '<div class="uvlog"><div class="uvlog-heading"><div><h2>▤ Logboek</h2><p>Overzicht van geregistreerde beveiligingsgebeurtenissen op je website.</p></div>';
        echo '<button type="button" class="uvlog-btn" id="uvlog-export">↓ Exporteren (CSV)</button></div>';
        echo '<div class="uvlog-stats">';
        foreach (array('critical'=>'Kritiek','warning'=>'Waarschuwingen','info'=>'Informatie') as $key=>$label) {
            echo '<div class="uvlog-stat uvlog-'.esc_attr($key).'"><span>'.esc_html($label).'</span><strong>'.esc_html((string)$counts[$key]).'</strong></div>';
        }
        echo '<div class="uvlog-stat"><span>Totaal</span><strong>'.esc_html((string)count($events)).'</strong></div></div>';
        echo '<div class="uvlog-layout"><div class="uvlog-main"><form class="uvlog-filters" method="get" action="'.esc_url(admin_url('admin.php')).'">';
        echo '<input type="hidden" name="page" value="'.esc_attr(isset($_GET['page']) ? sanitize_key(wp_unslash($_GET['page'])) : 'uviar-security').'">';
        echo '<input type="hidden" name="uvlog_active" value="1">';
        echo '<input type="search" name="uvlog_q" id="uvlog-search" value="'.esc_attr($uv_q).'" placeholder="Zoek in logboek..." aria-label="Zoek in logboek">';
        echo '<select name="uvlog_level" id="uvlog-level" aria-label="Filter niveau">';
        foreach (array(''=>'Alle niveaus','critical'=>'Kritiek','warning'=>'Waarschuwing','info'=>'Informatie') as $k=>$v) echo '<option value="'.esc_attr($k).'" '.selected($uv_level,$k,false).'>'.esc_html($v).'</option>';
        echo '</select><select name="uvlog_type" id="uvlog-type" aria-label="Filter gebeurtenis">';
        foreach (array(''=>'Alle gebeurtenissen','login'=>'Inlogpogingen','admin'=>'Beheerders','file'=>'Bestanden','scan'=>'Scans','update'=>'Updates','test'=>'Testmeldingen') as $k=>$v) echo '<option value="'.esc_attr($k).'" '.selected($uv_type,$k,false).'>'.esc_html($v).'</option>';
        echo '</select><select name="uvlog_days" id="uvlog-date" aria-label="Filter periode">';
        foreach (array(0=>'Alle datums',1=>'Laatste 24 uur',7=>'Laatste 7 dagen',30=>'Laatste 30 dagen') as $k=>$v) echo '<option value="'.esc_attr((string)$k).'" '.selected($uv_days,$k,false).'>'.esc_html($v).'</option>';
        echo '</select><button type="submit" class="uvlog-btn">Toepassen</button><a class="uvlog-btn" id="uvlog-reset" href="'.esc_url(add_query_arg(array('page'=>isset($_GET['page']) ? sanitize_key(wp_unslash($_GET['page'])) : 'uviar-security','uvlog_active'=>1), admin_url('admin.php'))).'" aria-label="Filters wissen">↻ Wissen</a></form>';
        // phpcs:enable WordPress.Security.NonceVerification.Recommended
        echo '<div class="uvlog-tablewrap"><table class="uvlog-table"><thead><tr><th>Datum &amp; tijd</th><th>Niveau</th><th>Gebeurtenis</th><th>Details</th><th>Actie</th></tr></thead><tbody id="uvlog-rows">';
        foreach ($events as $i=>$event) {
            $level=self::event_level($event);
            $title=self::event_title($event);
            $message=self::display_message($event['message'] ?? '');
            $time=self::event_time($event);
            $timestamp=0;
            try { $timestamp=isset($event['utc']) ? absint($event['utc']) : (new DateTimeImmutable($time, wp_timezone()))->getTimestamp(); } catch (Exception $e) {}
            echo '<tr tabindex="0" role="button" aria-label="Bekijk gebeurtenisdetails" data-uv-index="'.esc_attr((string)$i).'" data-uv-level="'.esc_attr($level).'" data-uv-type="'.esc_attr((string)($event['type'] ?? '')).'" data-uv-time="'.esc_attr((string)$timestamp).'">';
            echo '<td>'.esc_html($time).'</td><td><span class="uvlog-pill uvlog-'.esc_attr($level).'">'.esc_html(array('critical'=>'Kritiek','warning'=>'Waarschuwing','info'=>'Informatie')[$level]).'</span></td>';
            echo '<td><a class="uvlog-detail-link" href="#uvlog-detail-'.esc_attr((string)$i).'">'.esc_html($title).'</a></td><td class="uvlog-detailtext">'.esc_html($message).'</td>';
            echo '<td><a class="uvlog-btn uvlog-detail-link" href="#uvlog-detail-'.esc_attr((string)$i).'">◉ Bekijken</a></td></tr>';
        }
        echo '</tbody></table><p class="uvlog-empty" id="uvlog-empty" hidden>Geen gebeurtenissen gevonden.</p></div>';
        echo '<div class="uvlog-bottom"><span id="uvlog-count"></span><div><button type="button" class="uvlog-btn" id="uvlog-prev">‹ Vorige</button> <span id="uvlog-page"></span> <button type="button" class="uvlog-btn" id="uvlog-next">Volgende ›</button></div></div>';
        echo '<p class="uvlog-footnote">Maximaal 150 gebeurtenissen, maximaal 30 dagen bewaard. Niveaus zijn indicaties, geen bevestiging van een aanval. Er worden geen IP-adressen, wachtwoorden of ruwe inlognamen opgeslagen.</p>';
        echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'" onsubmit="return confirm(\'Alle logboekgegevens definitief verwijderen?\');"><input type="hidden" name="action" value="uviar_security_clear_log">';
        wp_nonce_field('uviar_security_clear_log'); echo '<input type="submit" class="button uviar-danger" value="Logboek wissen"></form></div>';
        echo '<aside class="uvlog-aside" id="uvlog-aside"><div class="uvlog-asidehead"><h3>Gebeurtenisdetails</h3><a class="uvlog-btn" href="#uvlog-aside" aria-label="Details sluiten">×</a></div><div id="uvlog-selected">Selecteer een gebeurtenis om details en advies te bekijken.</div>';
        foreach ($events as $i=>$event) {
            echo '<section class="uvlog-server-detail" id="uvlog-detail-'.esc_attr((string)$i).'">';
            echo '<h4>'.esc_html(self::event_title($event)).'</h4>';
            echo '<p><strong>Datum:</strong> '.esc_html(self::event_time($event)).'</p>';
            echo '<p><strong>Details:</strong> '.esc_html(self::display_message($event['message']??'')).'</p>';
            echo '<p><strong>Advies:</strong> '.esc_html(self::event_advice($event)).'</p>';
            echo '</section>';
        }
        echo '</aside></div></div>';
        $data=array();
        foreach ($events as $event) {
            $data[]=array('time'=>self::event_time($event),'level'=>self::event_level($event),'type'=>self::event_title($event),'message'=>self::display_message($event['message']??''),'advice'=>self::event_advice($event));
        }
        wp_add_inline_script('uviar-security-admin', 'window.uviarSecurityLogData = ' . wp_json_encode($data, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) . ';', 'before');
        // UVIAR CSS is loaded through wp_enqueue_style().
        // UVIAR JavaScript is loaded through wp_enqueue_script().
    }

    private static function render_overview($events, $alerts_enabled, $last_alert, $today_count) {
        $counts = array('critical'=>0,'warning'=>0,'info'=>0);
        foreach ($events as $event) { $level=self::event_level($event); if (isset($counts[$level])) { $counts[$level]++; } }
        $theme=wp_get_theme();
        $plugins=get_option('active_plugins', array());
        $last_scan=null;
        foreach ($events as $event) { if (($event['type']??'')==='scan') { $last_scan=$event; break; } }
        echo '<section class="uviar-security-panel" data-uv-panel="overview" aria-label="Overzicht"><div class="uvoverview">';
        echo '<div class="uvo-top"><div class="uvo-status"><span class="uvo-shield">♢</span><div><h2>Beveiligingsmonitor actief</h2><p>'.($counts['critical'] ? 'Er zijn '.esc_html((string)$counts['critical']).' mogelijk ernstige signalen in het bewaarde logboek.' : 'Geen als kritiek ingedeelde gebeurtenissen in het bewaarde logboek.').'</p><small>Dit is geen garantie dat de website veilig is. De plugin controleert alleen ingestelde onderdelen.</small></div></div>';
        foreach (array('critical'=>'Kritiek','warning'=>'Waarschuwingen','info'=>'Informatie') as $key=>$label) { echo '<div class="uvo-counter uvo-'.esc_attr($key).'"><span>'.esc_html($label).'</span><strong>'.esc_html((string)$counts[$key]).'</strong></div>'; }
        echo '<div class="uvo-counter"><span>Totaal</span><strong>'.esc_html((string)count($events)).'</strong></div></div>';
        echo '<div class="uvo-grid"><div class="uvo-card"><h3>◉ Website-informatie</h3><dl>';
        foreach (array('WordPress'=>get_bloginfo('version'),'Actief thema'=>$theme->get('Name').' ('.$theme->get('Version').')','Actieve plugins'=>(string)count($plugins),'PHP-versie'=>PHP_VERSION) as $label=>$value) { echo '<div><dt>'.esc_html($label).'</dt><dd>'.esc_html($value).'</dd></div>'; }
        echo '</dl></div><div class="uvo-card"><h3>◎ Laatste geregistreerde scan</h3>';
        if ($last_scan) { echo '<p><strong>'.esc_html((string)($last_scan['time']??'')).'</strong></p><p>'.esc_html(self::display_message($last_scan['message']??'')).'</p>'; } else { echo '<p>Er is nog geen scanmelding opgeslagen.</p>'; }
        echo '<p class="uvo-muted">Een scanmelding zegt niet dat alle bestanden zijn gecontroleerd.</p><button type="button" class="uvo-action" data-uvo-open="scans">Bekijk scans</button></div>';
        echo '<div class="uvo-card"><h3>⌁ Recente activiteiten</h3>';
        if (!$events) { echo '<p>Er zijn nog geen gebeurtenissen geregistreerd.</p>'; }
        foreach (array_slice($events,0,5) as $event) { echo '<div class="uvo-event"><span>'.esc_html(self::event_title($event)).'<small>'.esc_html(self::display_message($event['message']??'')).'</small></span><time>'.esc_html(self::event_time($event)).'</time></div>'; }
        echo '<button type="button" class="uvo-action" data-uvo-open="events">Bekijk volledig logboek</button></div></div>';
        echo '<div class="uvo-grid uvo-bottom"><div class="uvo-card"><h3>♧ Beveiligingsfuncties</h3><dl>';
        foreach (array('Inlogmonitor'=>'Registreert mislukte inlogpogingen','Gebruikersmonitor'=>'Registreert wijzigingen in gebruikersrechten','Bestandscontrole'=>'Controleert geselecteerde kernbestanden','E-mailmeldingen'=>'Verzending via WordPress') as $label=>$detail) { echo '<div><dt><strong>'.esc_html($label).'</strong><small>'.esc_html($detail).'</small></dt><dd>'.($label==='E-mailmeldingen'?($alerts_enabled?'Aan':'Uit'):'Aan').'</dd></div>'; }
        echo '</dl><p class="uvo-muted">Functies signaleren gebeurtenissen en blokkeren of herstellen niets automatisch.</p></div>';
        echo '<div class="uvo-card"><h3>⚡ Snelle acties</h3><div class="uvo-actions"><button type="button" class="uvo-action uvo-gold" data-uvo-open="scans">Nu naar bestandscontrole</button><button type="button" class="uvo-action" data-uvo-open="events">Logboek bekijken</button><button type="button" class="uvo-action" data-uvo-open="settings">Instellingen openen</button></div><p class="uvo-muted">De bestandscontrole wordt gestart op de Scans-pagina na jouw bevestiging.</p></div></div></div></section>';
        // UVIAR CSS is loaded through wp_enqueue_style().
        // UVIAR JavaScript is loaded through wp_enqueue_script().
    }

}
