"""مولّد تلقائياً — مكتبة uv_secure لـ APL.

مكتبة uv_secure للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية uv_secure، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

UV_SECURE_FUNCS = {
    "وف_سيكور_اوتبوت_فورماتيرس_جسون_فورماتير_جسون_فورماتير": "uv_secure.output_formatters.json_formatter.JsonFormatter",
    "وف_سيكور_اوتبوت_فورماتيرس_جسون_فورماتير_جسون_فورماتير_فورمات": "uv_secure.output_formatters.json_formatter.JsonFormatter.format",
    "وف_سيكور_اوتبوت_فورماتيرس_فورماتير_اوتبوت_فورماتير": "uv_secure.output_formatters.formatter.OutputFormatter",
    "وف_سيكور_اوتبوت_فورماتيرس_فورماتير_اوتبوت_فورماتير_فورمات": "uv_secure.output_formatters.formatter.OutputFormatter.format",
    "وف_سيكور_اوتبوت_فورماتيرس_كولومنس_فورماتير_كولومنس_فورماتير": "uv_secure.output_formatters.columns_formatter.ColumnsFormatter",
    "وف_سيكور_اوتبوت_فورماتيرس_كولومنس_فورماتير_كولومنس_فورماتير_فورمات": "uv_secure.output_formatters.columns_formatter.ColumnsFormatter.format",
    "وف_سيكور_اوتبوت_موديلس_اوتبوت_موديلس_خطأ_اوتبوت": "uv_secure.output_models.output_models.ErrorOutput",
    "وف_سيكور_اوتبوت_موديلس_اوتبوت_موديلس_ديبيندينسي_اوتبوت": "uv_secure.output_models.output_models.DependencyOutput",
    "وف_سيكور_اوتبوت_موديلس_اوتبوت_موديلس_سكان_ريسولتس_اوتبوت": "uv_secure.output_models.output_models.ScanResultsOutput",
    "وف_سيكور_اوتبوت_موديلس_اوتبوت_موديلس_فولنيرابيليتي_اوتبوت": "uv_secure.output_models.output_models.VulnerabilityOutput",
    "وف_سيكور_اوتبوت_موديلس_اوتبوت_موديلس_ملف_نتيجة_اوتبوت": "uv_secure.output_models.output_models.FileResultOutput",
    "وف_سيكور_اوتبوت_موديلس_اوتبوت_موديلس_مينتينانك_يسوي_اوتبوت": "uv_secure.output_models.output_models.MaintenanceIssueOutput",
    "وف_سيكور_باكاج_معلومات_باكاج_فهرس_دونلودير_باكاج_فهرس": "uv_secure.package_info.package_index_downloader.PackageIndex",
    "وف_سيكور_باكاج_معلومات_باكاج_فهرس_دونلودير_بروجيكت_حالة": "uv_secure.package_info.package_index_downloader.ProjectState",
    "وف_سيكور_باكاج_معلومات_باكاج_فهرس_دونلودير_بروجيكت_ستاتوس": "uv_secure.package_info.package_index_downloader.ProjectStatus",
    "وف_سيكور_باكاج_معلومات_باكاج_فهرس_دونلودير_دونلود_باكاج_ينديكسيس": "uv_secure.package_info.package_index_downloader.download_package_indexes",
    "وف_سيكور_باكاج_معلومات_باكاج_معلومات_دونلودير_باكاج_معلومات": "uv_secure.package_info.package_info_downloader.PackageInfo",
    "وف_سيكور_باكاج_معلومات_باكاج_معلومات_دونلودير_دونلود_باكاجيس": "uv_secure.package_info.package_info_downloader.download_packages",
    "وف_سيكور_باكاج_معلومات_باكاج_معلومات_دونلودير_دونلودس": "uv_secure.package_info.package_info_downloader.Downloads",
    "وف_سيكور_باكاج_معلومات_باكاج_معلومات_دونلودير_ديجيستس": "uv_secure.package_info.package_info_downloader.Digests",
    "وف_سيكور_باكاج_معلومات_باكاج_معلومات_دونلودير_فولنيرابيليتي": "uv_secure.package_info.package_info_downloader.Vulnerability",
    "وف_سيكور_باكاج_معلومات_باكاج_معلومات_دونلودير_كانونيكاليز_اسم": "uv_secure.package_info.package_info_downloader.canonicalize_name",
    "وف_سيكور_باكاج_معلومات_باكاج_معلومات_دونلودير_معلومات": "uv_secure.package_info.package_info_downloader.Info",
    "وف_سيكور_باكاج_معلومات_باكاج_معلومات_دونلودير_ورل": "uv_secure.package_info.package_info_downloader.Url",
    "وف_سيكور_باكاج_معلومات_ديبيندينسي_ملف_بارسير_بارس_بيلوك_تومل_ملف": "uv_secure.package_info.dependency_file_parser.parse_pylock_toml_file",
    "وف_سيكور_باكاج_معلومات_ديبيندينسي_ملف_بارسير_بارس_ريكويريمينتس_تكست_ملف": "uv_secure.package_info.dependency_file_parser.parse_requirements_txt_file",
    "وف_سيكور_باكاج_معلومات_ديبيندينسي_ملف_بارسير_بارس_نتيجة": "uv_secure.package_info.dependency_file_parser.ParseResult",
    "وف_سيكور_باكاج_معلومات_ديبيندينسي_ملف_بارسير_بارس_وف_قفل_ملف": "uv_secure.package_info.dependency_file_parser.parse_uv_lock_file",
    "وف_سيكور_باكاج_معلومات_ديبيندينسي_ملف_بارسير_ديبيندينسي": "uv_secure.package_info.dependency_file_parser.Dependency",
    "وف_سيكور_باكاج_وتيلس_اسم_وتيلس_كانونيكاليز_اسم": "uv_secure.package_utils.name_utils.canonicalize_name",
    "وف_سيكور_ديبيندينسي_تشيكير_باكاج_بروسيسينج_بروسيس_باكاج_ميتاداتا": "uv_secure.dependency_checker.package_processing.process_package_metadata",
    "وف_سيكور_ديبيندينسي_تشيكير_باكاج_بروسيسينج_بويلد_يجنور_باكاجيس": "uv_secure.dependency_checker.package_processing.build_ignore_packages",
    "وف_سيكور_ديبيندينسي_تشيكير_تول_اوديت_تشيك_جلوبال_وف_تول": "uv_secure.dependency_checker.tool_audit.check_global_uv_tool",
    "وف_سيكور_ديبيندينسي_تشيكير_تول_اوديت_تشيك_ينستاليد_وف_سيكور_باكاج": "uv_secure.dependency_checker.tool_audit.check_installed_uv_secure_package",
    "وف_سيكور_ديبيندينسي_تشيكير_تول_اوديت_ديتيكت_وف_سيكور_فيرسيون": "uv_secure.dependency_checker.tool_audit.detect_uv_secure_version",
    "وف_سيكور_ديبيندينسي_تشيكير_ديبيندينسي_تشيكير_تشيك_قفل_فيليس": "uv_secure.dependency_checker.dependency_checker.check_lock_files",
    "وف_سيكور_ديبيندينسي_تشيكير_ستاتوس_شغّل_ستاتوس": "uv_secure.dependency_checker.status.RunStatus",
    "وف_سيكور_ديبيندينسي_تشيكير_سكان_رونير_تشيك_قفل_فيليس": "uv_secure.dependency_checker.scan_runner.check_lock_files",
    "وف_سيكور_ديبيندينسي_تشيكير_سكان_رونير_ونوسيد_يجنور_اناليسيس": "uv_secure.dependency_checker.scan_runner.UnusedIgnoreAnalysis",
    "وف_سيكور_ديبيندينسي_تشيكير_سكان_رونير_ونوسيد_يجنور_بوليسي_نتيجة": "uv_secure.dependency_checker.scan_runner.UnusedIgnorePolicyResult",
    "وف_سيكور_ديبيندينسي_تشيكير_سيفيريتي_بارس_داتاباس_سبيسيفيك_سيفيريتي": "uv_secure.dependency_checker.severity.parse_database_specific_severity",
    "وف_سيكور_ديبيندينسي_تشيكير_سيفيريتي_بارس_كفس_سكور": "uv_secure.dependency_checker.severity.parse_cvss_score",
    "وف_سيكور_ديبيندينسي_تشيكير_سيفيريتي_ساف_عشري": "uv_secure.dependency_checker.severity.safe_float",
    "وف_سيكور_ديبيندينسي_تشيكير_سيفيريتي_سيفيريتي_فروم_كفس_سكور": "uv_secure.dependency_checker.severity.severity_from_cvss_score",
    "وف_سيكور_ديبيندينسي_تشيكير_سيفيريتي_سيفيريتي_فروم_نص": "uv_secure.dependency_checker.severity.severity_from_str",
    "وف_سيكور_ديبيندينسي_تشيكير_سيفيريتي_يكستراكت_فولنيرابيليتي_سيفيريتي": "uv_secure.dependency_checker.severity.extract_vulnerability_severity",
    "وف_سيكور_ديبيندينسي_تشيكير_فولنيرابيليتي_صفّي_صفّي_فولنيرابيليتيس": "uv_secure.dependency_checker.vulnerability_filter.filter_vulnerabilities",
    "وف_سيكور_ديبيندينسي_تشيكير_فولنيرابيليتي_صفّي_ماتشيد_يجنور_يدس": "uv_secure.dependency_checker.vulnerability_filter.matched_ignore_ids",
    "وف_سيكور_ديبيندينسي_تشيكير_فولنيرابيليتي_صفّي_هل_ونفيكسيد": "uv_secure.dependency_checker.vulnerability_filter.is_unfixed",
    "وف_سيكور_ديبيندينسي_تشيكير_ملف_تشيكير_تشيك_ديبيندينسيس": "uv_secure.dependency_checker.file_checker.check_dependencies",
    "وف_سيكور_ديبيندينسي_تشيكير_وسف_بريبار_فولنيرابيليتي_فور_ينريتشمينت": "uv_secure.dependency_checker.osv.prepare_vulnerability_for_enrichment",
    "وف_سيكور_ديبيندينسي_تشيكير_وسف_فيتش_وسف_سيفيريتي_بيانات": "uv_secure.dependency_checker.osv.fetch_osv_severity_data",
    "وف_سيكور_ديبيندينسي_تشيكير_وسف_كوليكت_ينريتشمينت_ادفيسوري_يدس": "uv_secure.dependency_checker.osv.collect_enrichment_advisory_ids",
    "وف_سيكور_ديبيندينسي_تشيكير_وسف_هل_كنون_ادفيسوري_يد": "uv_secure.dependency_checker.osv.is_known_advisory_id",
    "وف_سيكور_ديبيندينسي_تشيكير_وسف_وسف_داتاباس_سبيسيفيك": "uv_secure.dependency_checker.osv.OsvDatabaseSpecific",
    "وف_سيكور_ديبيندينسي_تشيكير_وسف_وسف_سيفيريتي_ينتري": "uv_secure.dependency_checker.osv.OsvSeverityEntry",
    "وف_سيكور_ديبيندينسي_تشيكير_وسف_وسف_فولنيرابيليتي_بيلود": "uv_secure.dependency_checker.osv.OsvVulnerabilityPayload",
    "وف_سيكور_ديبيندينسي_تشيكير_وسف_يكستراكت_وسف_أقصى_نوميريك_كفس_سكور": "uv_secure.dependency_checker.osv.extract_osv_max_numeric_cvss_score",
    "وف_سيكور_ديبيندينسي_تشيكير_وسف_يكستراكت_وسف_داتاباس_سبيسيفيك_سيفيريتي": "uv_secure.dependency_checker.osv.extract_osv_database_specific_severity",
    "وف_سيكور_ديبيندينسي_تشيكير_وسف_يكستراكت_وسف_سيفيريتي": "uv_secure.dependency_checker.osv.extract_osv_severity",
    "وف_سيكور_ديبيندينسي_تشيكير_وسف_ينريتش_فولنيرابيليتي_سيفيريتي_بيانات": "uv_secure.dependency_checker.osv.enrich_vulnerability_severity_data",
    "وف_سيكور_ديبيندينسي_تشيكير_وف_تول_ديتيكت_وف_فيرسيون": "uv_secure.dependency_checker.uv_tool.detect_uv_version",
    "وف_سيكور_ديبيندينسي_تشيكير_وف_تول_يكستراكت_وف_فيرسيون": "uv_secure.dependency_checker.uv_tool.extract_uv_version",
    "وف_سيكور_ديريكتوري_سكانير_ديريكتوري_سكانير_جلب_ديبيندينسي_فيليس_إلى_إعداد_ساورك_طبّق": "uv_secure.directory_scanner.directory_scanner.get_dependency_files_to_config_source_map",
    "وف_سيكور_ديريكتوري_سكانير_ديريكتوري_سكانير_جلب_ديبيندينسي_فيليس_إلى_إعداد_طبّق": "uv_secure.directory_scanner.directory_scanner.get_dependency_files_to_config_map",
    "وف_سيكور_ديريكتوري_سكانير_ديريكتوري_سكانير_جلب_ديبيندينسي_فيليس_اند_ساورك_مابس": "uv_secure.directory_scanner.directory_scanner.get_dependency_files_and_source_maps",
    "وف_سيكور_ديريكتوري_سكانير_ديريكتوري_سكانير_جلب_ديبيندينسي_ملف_إلى_إعداد_ساورك_طبّق": "uv_secure.directory_scanner.directory_scanner.get_dependency_file_to_config_source_map",
    "وف_سيكور_ديريكتوري_سكانير_ديريكتوري_سكانير_جلب_ديبيندينسي_ملف_إلى_إعداد_طبّق": "uv_secure.directory_scanner.directory_scanner.get_dependency_file_to_config_map",
    "وف_سيكور_ديريكتوري_سكانير_ديريكتوري_سكانير_جلب_ديبيندينسي_ملف_اند_ساورك_مابس": "uv_secure.directory_scanner.directory_scanner.get_dependency_file_and_source_maps",
    "وف_سيكور_شغّل_مين": "uv_secure.run.main",
    "وف_سيكور_كاتشينج_ذاكرة_مؤقتة_ماناجير_ذاكرة_مؤقتة_ماناجير": "uv_secure.caching.cache_manager.CacheManager",
    "وف_سيكور_كاتشينج_ذاكرة_مؤقتة_ماناجير_ذاكرة_مؤقتة_ماناجير_أغلق": "uv_secure.caching.cache_manager.CacheManager.close",
    "وف_سيكور_كاتشينج_ذاكرة_مؤقتة_ماناجير_ذاكرة_مؤقتة_ماناجير_جلب_ور_كومبوت": "uv_secure.caching.cache_manager.CacheManager.get_or_compute",
    "وف_سيكور_كاتشينج_ذاكرة_مؤقتة_ماناجير_ذاكرة_مؤقتة_ماناجير_ينيت": "uv_secure.caching.cache_manager.CacheManager.init",
    "وف_سيكور_كاتشينج_ذاكرة_مؤقتة_ماناجير_ذاكرة_مؤقتة_ينتري": "uv_secure.caching.cache_manager.CacheEntry",
    "وف_سيكور_كاتشينج_ذاكرة_مؤقتة_ماناجير_سقليت_لوكيد_خطأ": "uv_secure.caching.cache_manager.SqliteLockedError",
    "وف_سيكور_كونفيجوراتيون_إعداد_فاكتوري_إعداد_كلي_ارج_فاكتوري": "uv_secure.configuration.config_factory.config_cli_arg_factory",
    "وف_سيكور_كونفيجوراتيون_إعداد_فاكتوري_إعداد_ملف_فاكتوري": "uv_secure.configuration.config_factory.config_file_factory",
    "وف_سيكور_كونفيجوراتيون_تومل_فيكسير_فيكس_ابليد_سوماري": "uv_secure.configuration.toml_fixer.FixAppliedSummary",
    "وف_سيكور_كونفيجوراتيون_تومل_فيكسير_فيكس_ونوسيد_يجنوريس_ين_تومل_إعداد": "uv_secure.configuration.toml_fixer.fix_unused_ignores_in_toml_config",
    "وف_سيكور_كونفيجوراتيون_كونفيجوراتيون_اوتبوت_فورمات": "uv_secure.configuration.configuration.OutputFormat",
    "وف_سيكور_كونفيجوراتيون_كونفيجوراتيون_سيفيريتي_ليفيل": "uv_secure.configuration.configuration.SeverityLevel",
    "وف_سيكور_كونفيجوراتيون_كونفيجوراتيون_فولنيرابيليتي_كريتيريا": "uv_secure.configuration.configuration.VulnerabilityCriteria",
    "وف_سيكور_كونفيجوراتيون_كونفيجوراتيون_كونفيجوراتيون": "uv_secure.configuration.configuration.Configuration",
    "وف_سيكور_كونفيجوراتيون_كونفيجوراتيون_مينتينابيليتي_كريتيريا": "uv_secure.configuration.configuration.MaintainabilityCriteria",
    "وف_سيكور_كونفيجوراتيون_كونفيجوراتيون_وفيريد_إعداد": "uv_secure.configuration.configuration.override_config",
    "وف_سيكور_كونفيجوراتيون_كونفيجوراتيون_وفيريد_كونفيجوراتيون": "uv_secure.configuration.configuration.OverrideConfiguration",
    "وف_سيكور_كونفيجوراتيون_يكسيبتيونس_وف_سيكور_كونفيجوراتيون_خطأ": "uv_secure.configuration.exceptions.UvSecureConfigurationError",
}

UV_SECURE_CONSTS = {
    "وف_سيكور_باكاج_معلومات_باكاج_فهرس_دونلودير_بروجيكت_حالة_ارتشيفيد": "uv_secure.package_info.package_index_downloader.ProjectState.ARCHIVED",
    "وف_سيكور_باكاج_معلومات_باكاج_فهرس_دونلودير_بروجيكت_حالة_اكتيف": "uv_secure.package_info.package_index_downloader.ProjectState.ACTIVE",
    "وف_سيكور_باكاج_معلومات_باكاج_فهرس_دونلودير_بروجيكت_حالة_ديبريكاتيد": "uv_secure.package_info.package_index_downloader.ProjectState.DEPRECATED",
    "وف_سيكور_باكاج_معلومات_باكاج_فهرس_دونلودير_بروجيكت_حالة_كوارانتينيد": "uv_secure.package_info.package_index_downloader.ProjectState.QUARANTINED",
    "وف_سيكور_ديبيندينسي_تشيكير_USER_AGENT": "uv_secure.dependency_checker.USER_AGENT",
    "وف_سيكور_ديبيندينسي_تشيكير_تول_اوديت_جلوبال_UV_TOOL_LABEL": "uv_secure.dependency_checker.tool_audit.GLOBAL_UV_TOOL_LABEL",
    "وف_سيكور_ديبيندينسي_تشيكير_تول_اوديت_جلوبال_UV_سيكور_باكاج_LABEL": "uv_secure.dependency_checker.tool_audit.GLOBAL_UV_SECURE_PACKAGE_LABEL",
    "وف_سيكور_ديبيندينسي_تشيكير_ديبيندينسي_تشيكير_USER_AGENT": "uv_secure.dependency_checker.dependency_checker.USER_AGENT",
    "وف_سيكور_ديبيندينسي_تشيكير_سكان_رونير_جلوبال_UV_TOOL_LABEL": "uv_secure.dependency_checker.scan_runner.GLOBAL_UV_TOOL_LABEL",
    "وف_سيكور_ديبيندينسي_تشيكير_سكان_رونير_جلوبال_UV_سيكور_باكاج_LABEL": "uv_secure.dependency_checker.scan_runner.GLOBAL_UV_SECURE_PACKAGE_LABEL",
    "وف_سيكور_ديبيندينسي_تشيكير_وف_تول_PIPE": "uv_secure.dependency_checker.uv_tool.PIPE",
    "وف_سيكور_شغّل_افتراضي_HTTPX_CACHE_TTL_ثوانٍ": "uv_secure.run.DEFAULT_HTTPX_CACHE_TTL_SECONDS",
    "وف_سيكور_كونفيجوراتيون_كونفيجوراتيون_اوتبوت_فورمات_JSON": "uv_secure.configuration.configuration.OutputFormat.JSON",
    "وف_سيكور_كونفيجوراتيون_كونفيجوراتيون_اوتبوت_فورمات_كولومنس": "uv_secure.configuration.configuration.OutputFormat.COLUMNS",
    "وف_سيكور_كونفيجوراتيون_كونفيجوراتيون_سيفيريتي_ليفيل_HIGH": "uv_secure.configuration.configuration.SeverityLevel.HIGH",
    "وف_سيكور_كونفيجوراتيون_كونفيجوراتيون_سيفيريتي_ليفيل_LOW": "uv_secure.configuration.configuration.SeverityLevel.LOW",
    "وف_سيكور_كونفيجوراتيون_كونفيجوراتيون_سيفيريتي_ليفيل_كريتيكال": "uv_secure.configuration.configuration.SeverityLevel.CRITICAL",
    "وف_سيكور_كونفيجوراتيون_كونفيجوراتيون_سيفيريتي_ليفيل_ميديوم": "uv_secure.configuration.configuration.SeverityLevel.MEDIUM",
}

IMPORT_MODULES = ['uv_secure', 'uv_secure.caching.cache_manager', 'uv_secure.configuration.config_factory', 'uv_secure.configuration.configuration', 'uv_secure.configuration.exceptions', 'uv_secure.configuration.toml_fixer', 'uv_secure.dependency_checker', 'uv_secure.dependency_checker.dependency_checker', 'uv_secure.dependency_checker.file_checker', 'uv_secure.dependency_checker.osv', 'uv_secure.dependency_checker.package_processing', 'uv_secure.dependency_checker.scan_runner', 'uv_secure.dependency_checker.severity', 'uv_secure.dependency_checker.status', 'uv_secure.dependency_checker.tool_audit', 'uv_secure.dependency_checker.uv_tool', 'uv_secure.dependency_checker.vulnerability_filter', 'uv_secure.directory_scanner.directory_scanner', 'uv_secure.output_formatters.columns_formatter', 'uv_secure.output_formatters.formatter', 'uv_secure.output_formatters.json_formatter', 'uv_secure.output_models.output_models', 'uv_secure.package_info.dependency_file_parser', 'uv_secure.package_info.package_index_downloader', 'uv_secure.package_info.package_info_downloader', 'uv_secure.package_utils.name_utils', 'uv_secure.run']
IMPORT_CHECK = r"(?<![\w.])(?:uv_secure)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

UV_SECURE_HELP = [
    "# uv_secure - مكتبة uv_secure للغة APL",
]

_UV_SECURE_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _uv_secure_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in UV_SECURE_CONSTS:
        return UV_SECURE_CONSTS[word]
    if word in UV_SECURE_FUNCS:
        return UV_SECURE_FUNCS[word] + (open_paren or "")
    return match.group(0)


def UV_SECURE_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _UV_SECURE_TOKEN.sub(_uv_secure_replace, text)
