"""Localized report/UI labels (tr/en), shared by the free core and the Pro report."""
from __future__ import annotations

_LABELS: dict[str, dict[str, str]] = {
    "tr": {
        "lang": "tr",
        "report_title": "Olay Müdahale Raporu",
        "confidential": "GİZLİ",
        "conf_notice": "GİZLİ — Yetkisiz dağıtım yasaktır",
        "sample_banner": "ÖRNEK RAPOR",
        "sample_note": (
            "Bu rapor hizmet kalitesini göstermek için hazırlanmış örnek bir çalışmadır. "
            "Sistem ve kullanıcı adları anonimleştirilmiştir; özgün Windows artifact "
            "değerleri (ör. servis adları) delil bütünlüğü için olduğu gibi korunmuştur."
        ),
        "page": "Sayfa",
        "page_of": "/",
        "field_case": "Vaka",
        "field_analyst": "Analist",
        "field_org": "Kurum",
        "field_period": "İncelenen Dönem",
        "field_report_state": "Rapor Durumu",
        "field_tool_version": "Rapor Aracı Sürümü",
        "field_config_digest": "Tespit Yapılandırması Özeti (SHA-256)",
        "not_available": "Mevcut değil",
        "field_date": "Rapor Tarihi",
        # --- Case info & chain of custody ---
        "sec_coc": "Vaka Bilgileri ve Delil Zinciri",
        "coc_intro": (
            "Bu bölüm, vaka künyesini ve delillerin bütünlüğü ile yaşam döngüsünü (delil zinciri) "
            "belgeler — adli geçerlilik için delilin kaynağı, doğrulama özetleri ve işlenme süreci "
            "kayıt altına alınmıştır."
        ),
        "coc_case_subtitle": "Vaka Künyesi",
        "coc_hash_subtitle": "Delil Bütünlüğü — SHA-256 Hash Doğrulama",
        "coc_hash_intro": (
            "İşlenen her delil dosyasının SHA-256 özeti aşağıda verilmiştir; bu değerler delilin "
            "analiz boyunca değiştirilmediğini doğrular."
        ),
        "coc_chain_subtitle": "Delil Zinciri (Chain of Custody)",
        "coc_statement_subtitle": "Analist Beyanı",
        "field_case_number": "Vaka Numarası",
        "field_review_date": "İnceleme Tarihi",
        "field_evidence_source": "Delil Kaynağı",
        "th_field": "Alan",
        "th_file": "Dosya Adı",
        "th_size": "Boyut",
        "th_hash": "SHA-256",
        "th_datetime": "Tarih / Saat",
        "th_action": "İşlem",
        "th_responsible": "Sorumlu",
        "chain_collected": "Delil toplandı (kaynak sistemden)",
        "chain_hashed": "SHA-256 bütünlük özetleri hesaplandı",
        "chain_analyzed": "Analiz gerçekleştirildi (DFIR Reporter)",
        "coc_collector": "Toplama ekibi",
        "not_specified": "Belirtilmedi",
        "coc_missing_meta": (
            "Not: Delil toplama tarihi ve/veya toplayan kişi/ekip, içe aktarılan "
            "kaynaklarda kayıtlı değildir ve bu alanlar türetilmemiştir; "
            "'Belirtilmedi' olarak bırakılmıştır. Bu bilgi, toplamayı yapan taraftan "
            "temin edilip vaka bilgilerine girilmelidir."
        ),
        "evidence_source_default": "Belirtilmedi",
        "coc_statement": (
            "Bu rapordaki bulgular, yukarıda SHA-256 özetleri belirtilen delil dosyaları üzerinde "
            "yapılan inceleme sonucu elde edilmiştir. Deliller analiz boyunca değiştirilmemiş ve "
            "bütünlükleri korunmuştur. İnceleme, {analyst} tarafından {date} tarihinde "
            "gerçekleştirilmiştir."
        ),
        "coc_no_files": "Hash hesaplanacak delil dosyası belirtilmemiştir.",
        "coc_collections_subtitle": "Koleksiyon Kaynakları",
        "coc_collections_intro": (
            "Analiz, aşağıdaki ham toplayıcı çıktılarından başlatılmıştır. Artefaktlar "
            "Eric Zimmerman araçlarıyla CSV'ye dönüştürülerek işlenmiş; koleksiyondan hiçbir "
            "dosya çalıştırılmamıştır. Orijinal arşivlerin ve keşfedilen artefakt dosyalarının "
            "SHA-256 özetleri bir sonraki tabloda yer alır."
        ),
        "th_collection": "Koleksiyon",
        "th_layout": "Tür",
        "th_coll_host": "Host (Belirlenme Yöntemi)",
        "th_coll_tools": "Toplayıcı / Dönüştürücüler",
        "th_coll_artifacts": "Artefaktlar",
        "coll_host_metadata": "koleksiyon metadata'sından",
        "coll_host_archive": "arşiv adından",
        "coll_host_folder": "klasör adından",
        "coll_host_cli": "--host ile analist tarafından",
        "coll_host_none": "belirlenemedi",
        "coll_tool_unknown": "bilinmiyor (koleksiyonda metadata yok)",
        "coll_artifacts_val": "{evtx} EVTX, {pf} Prefetch, {amcache} Amcache",
        "sec_exec": "Yönetici Özeti",
        "sec_scope": "Kapsam ve Metodoloji",
        "sec_toc": "İçindekiler",
        "sec_figtab": "Şekiller ve Tablolar Listesi",
        "figtab_figures": "Şekiller",
        "figtab_tables": "Tablolar",
        "toc_hint": (
            "(Sayfa numaraları ve girdiler Word'de güncellenir: tabloyu seçip F9'a basın "
            "veya belgeyi açarken \"Alanları güncelle\" seçeneğini onaylayın.)"
        ),
        "fig_label": "Şekil",
        "tbl_label": "Tablo",
        "sec_findings": "Bulgular",
        "finding_prefix": "Bulgu",
        "sec_informational": (
            "Bilgilendirici Gözlemler "
            "(Otomatik olarak bilinen meşru davranış sınıfına ayrıldı)"
        ),
        "sec_false_positive": "Analist Tarafından Yanlış Pozitif Değerlendirilen Tespitler",
        "fp_intro": (
            "Aşağıdaki otomatik tespitler analist incelemesinde YANLIŞ POZİTİF olarak "
            "değerlendirilmiştir. Şeffaflık için listelenirler ancak bulgu sayılarına, genel "
            "risk düzeyine, grafiklere, IOC tablosuna ve MITRE ATT&CK haritasına DAHİL EDİLMEZLER."
        ),
        "tbl_cap_fp": "Yanlış pozitif değerlendirilen tespitler",
        "th_no": "No",
        "th_rule": "Kaynak",
        "th_decision": "Karar",
        "th_fp_reason": "Analist Gerekçesi",
        "fp_no_reason": "Gerekçe belirtilmedi",
        "engine_builtin": "Yerleşik kural",
        "engine_sigma": "Sigma kuralı",
        # Spelled out: this is the ONLY thing in the report that means a real
        # comparison against a list the analyst supplied.
        "engine_ioc": "Analist IOC listesi eşleşmesi",
        "engine_hayabusa": "Hayabusa uyarısı (içe aktarıldı)",
        "engine_chainsaw": "Chainsaw uyarısı (içe aktarıldı)",
        "art_Chainsaw": "Chainsaw tespitleri (içe aktarıldı)",
        "engine_edr": "EDR uyarısı (içe aktarıldı)",
        "engine_ips": "IPS / tehdit önleme uyarısı (içe aktarıldı)",
        "engine_correlation": "Saldırı zinciri korelasyonu (birden çok bulgunun özeti)",
        "sec_timeline": "Olay Zaman Çizelgesi",
        # NOT "Tehdit Göstergeleri (IOC)": these values are EXTRACTED from the
        # evidence, never matched against threat intelligence. The old name implied
        # an IOC-list comparison the tool had not performed.
        "sec_iocs": "Gözlenen Göstergeler",
        "sec_reco": "İyileştirme Önerileri",
        "sec_conclusion": "Sonuç",
        "sec_appendix": "Ek",
        "f_severity": "Önem Derecesi",
        "f_risk": "Risk Skoru",
        "f_confidence": "Güven Düzeyi",
        "f_confidence_why": "Güven Gerekçesi",
        "conf_why_confirmed": "Analist tarafından doğrulandı; kanıt gözden geçirildi.",
        "conf_why_likely": (
            "Analist muhtemel olarak değerlendirdi; kesinleştirmek için ek kanıt gerekir."
        ),
        "conf_why_log_cleared": (
            "Günlük temizleme olayının gerçekleştiği kesindir; ancak kötü niyetli bir iz "
            "gizleme mi yoksa meşru bakım mı olduğu analist doğrulaması gerektirir."
        ),
        "conf_why_defender": (
            "Defender tespiti gerçektir; ancak tehdidin başarıyla çalıştığı veya "
            "temizlenemediği kesin değildir — aksiyon/sonuç alanları incelenmelidir."
        ),
        "conf_why_brute_success": (
            "Aynı uzak kaynak ve oturum türünden başarısızlık-sonra-başarı deseni güçlü bir "
            "göstergedir; hesap ele geçirme OLASIDIR, kesinleştirme için doğrulama gerekir."
        ),
        "conf_why_brute_attempt": (
            "Tekrarlayan başarısız oturum açma girişimleri kesindir; başarı gözlenmediğinden "
            "erişim sağlandığına dair kanıt yoktur."
        ),
        "conf_why_powershell": (
            "Şüpheli PowerShell anahtar kelimeleri betikte mevcuttur; niyet ve etki tam "
            "betik incelemesiyle doğrulanmalıdır."
        ),
        "conf_why_account_group": (
            "Hesap oluşturma ve gruba ekleme aynı kimlikte ilişkilendirildi; yetkili bir "
            "süreç olup olmadığı doğrulanmalıdır."
        ),
        "conf_why_local_auth": (
            "Kaynak yerel/loopback olduğundan uzaktan hesap ele geçirme göstergesi değildir; "
            "büyük olasılıkla yerel UAC/oturum davranışıdır (düşük güven)."
        ),
        "conf_why_default": (
            "Otomatik kural eşleşmesi; kanıt gücü olaya bağlıdır ve analist doğrulaması önerilir."
        ),
        "f_status": "Durum",
        "f_analyst_note": "Analist Notu",
        "f_note_derived": "Zincirin kararı, adımlarına verilen analist kararlarından türetildi.",
        "f_chain_rejected": ("Analistin yanlış pozitif / kapsam dışı saydığı adım (zincir "
                             "yalnızca kalan adımlara dayanır)"),
        "status_auto_unverified": "Otomatik tespit (doğrulanmadı)",
        "status_analyst_confirmed": "Analist tarafından doğrulandı",
        "status_false_positive": "Yanlış pozitif olarak işaretlendi",
        "draft_watermark": "TASLAK — ANALİST İNCELEMESİ GEREKLİDİR",
        "verdict_confirmed": "Doğrulandı (analist)",
        "verdict_likely": "Muhtemel (analist)",
        "verdict_needs_review": "İncelenmeli (analist doğrulaması bekliyor)",
        "verdict_false_positive": "Yanlış Pozitif (analist)",
        "verdict_excluded": "Hariç Tutuldu (analist)",
        "risk_suffix": "/10",
        "conf_certain": "Kesin",
        "conf_high": "Yüksek",
        "conf_medium": "Orta",
        "conf_low": "Düşük",
        "f_description": "Açıklama",
        "f_affected": "Etkilenen Sistemler",
        "f_mitre": "MITRE ATT&CK Teknikleri",
        "f_evidence_trail": "Kanıt İzi",
        "f_evidence_trail_val": "Kaynak dosya: {files} | EventRecordID: {records} | Kanal: {channels}",
        "f_evidence_trail_artifact": (
            "{artifacts} artefaktına dayanır; bu artefaktlar Windows kanalı / "
            "EventRecordID taşımaz. Kaynak kimliği: {ids}"
        ),
        "f_events": "İlgili Olaylar",
        "f_reco": "Öneri",
        "th_time": "Zaman (UTC)",
        "th_host": "Host",
        "th_channel": "Kanal",
        "th_user": "Kullanıcı",
        "th_type": "Olay Türü",
        "th_desc": "Açıklama",
        "th_eid": "Olay ID",
        "th_category": "Kategori",
        "th_value": "Değer",
        "th_source_finding": "Kaynak Bulgu",
        "ioc_ip": "IP Adresleri",
        "ioc_workstation": "Makineler",
        "ioc_user": "Kullanıcı Hesapları",
        "ioc_group": "Gruplar",
        "ioc_file": "Servisler / Dosyalar",
        "ioc_threat": "Tehdit Adları",
        "ioc_url": "URL'ler",
        "ioc_hash": "Hash Değerleri",
        "ioc_none": "Bulgulardan çıkarılan bir gösterge bulunmamaktadır.",
        "ioc_accounts_subtitle": "Olayla İlgili / İncelenecek Hesaplar",
        "ioc_accounts_intro": (
            "Aşağıdaki hesaplar olayla ilişkilidir (hedef alınan, olası uzlaşma altındaki veya "
            "oluşturulan). Bunlar engelleme göstergesi değil, inceleme/parola sıfırlama gerektiren "
            "kimliklerdir."
        ),
        "host_unattributed": "Atanamayan",
        "host_undetermined": "Belirlenemedi (artefakt host bilgisi içermiyor)",
        "narr_draft_note": ("Ön değerlendirme — aşağıdaki anlatı otomatik tespitlere dayanır ve "
            "analist doğrulaması gerektirir; bulgular kesin sonuç olarak yorumlanmamalıdır."),
        "exec_stats_title": "Özet İstatistikler",
        "exec_stat_metric": "Metrik",
        "exec_stat_value": "Değer",
        "exec_stat_events": "Toplam Analiz Edilen Olay",
        "exec_stat_findings": "Gerçek Tehdit Bulgusu",
        "exec_stat_state": "Rapor Durumu",
        "exec_stat_matches": "Kural Eşleşmesi (ham tespit)",
        "exec_stat_candidates": "Aday Bulgu (incelenecek)",
        "exec_stat_included": "Rapora Dahil Edilen Bulgu",
        "exec_stat_chains": "Saldırı Zinciri / Kampanya Özeti",
        "exec_stat_confirmed": "Analist Tarafından Doğrulanan (confirmed)",
        "exec_stat_likely": "Muhtemel (likely)",
        "exec_stat_review": "İnceleme Bekleyen Rapor Bulgusu",
        "exec_stat_fp": "Yanlış Pozitif (analist)",
        "state_draft": "TASLAK",
        "state_final": "FİNAL",
        "exec_stat_info": "Bilgilendirici Gözlem (otomatik sınıflandırma)",
        "exec_stat_hosts": "Etkilenen Sistem Sayısı",
        "exec_stat_sev": "{sev} Önem Dereceli Bulgu",
        "exec_none": "İnceleme sırasında gerçek bir tehdit bulgusu tespit edilmemiştir.",
        "info_intro": (
            "Aşağıdaki öğeler ARAÇ TARAFINDAN OTOMATİK olarak bilinen meşru işletim "
            "sistemi / yazılım davranışı sınıfına ayrılmıştır. Bu sınıflandırma bir "
            "analist incelemesi DEĞİLDİR; 'Analist Kararı' sütunu yalnızca analistin "
            "gerçekten kaydettiği kararı gösterir ve triage edilmemiş satırlarda "
            "'Analist kararı yok' yazar. Bu gözlemler FINAL rapor kapısını engellemez "
            "ve tehdit sayımlarına dahil edilmez; kapsamlılık için listelenir."
        ),
        "th_observation": "Gözlem",
        "th_why": "Otomatik sınıflandırma gerekçesi",
        "th_analyst_verdict": "Analist Kararı",
        "info_no_verdict": "Analist kararı yok (triage edilmedi)",
        # Executive narrative (non-technical story) — composed from present findings.
        "exec_narr_initial_success": (
            "{time} tarihinde, saldırgan '{host}' sistemine {account} hesabını hedef alan başarılı "
            "bir parola deneme (brute force) saldırısıyla ilk erişimi elde etmiştir."
        ),
        "exec_narr_initial_attempt": (
            "{time} tarihinde '{host}' sistemine {account} hesabı üzerinden parola deneme (brute "
            "force) girişimleri gözlemlenmiştir."
        ),
        "exec_narr_initial_success_q": (
            "{time} tarihinde, saldırgan '{host}' sistemine {account} hesabını hedef alan başarılı "
            "bir parola deneme (brute force) saldırısıyla tespit edilebilen ilk erişimi elde "
            "etmiştir."
        ),
        "exec_narr_earlier_note": (
            "Bu erişimden önce de yüksek önemli şüpheli aktivite kayıtlıdır; bu durum daha erken "
            "bir ele geçirmeye veya silinmiş/eksik günlüklere işaret ediyor olabilir."
        ),
        # Hedged (draft) variants — used when no finding is confirmed, so the
        # executive summary states possibilities requiring analyst validation
        # rather than asserting attacker actions.
        "exec_narr_initial_success_draft": (
            "{time} tarihinde '{host}' sistemine {account} hesabını hedef alan başarılı bir "
            "parola deneme (brute force) girişimine ilişkin olası ilk erişim göstergeleri "
            "tespit edilmiştir (analist doğrulaması gerekli)."
        ),
        "exec_narr_initial_success_q_draft": (
            "{time} tarihinde '{host}' sistemine {account} hesabını hedef alan başarılı brute "
            "force girişimine ilişkin, tespit edilebilen en erken olası erişim göstergeleri "
            "tespit edilmiştir (doğrulama gerekli)."
        ),
        "exec_narr_earlier_note_draft": (
            "Bu erişimden önce de yüksek önemli şüpheli aktivite kayıtlıdır; bu durum daha erken "
            "bir aktiviteye veya silinmiş/eksik günlüklere işaret ediyor olabilir."
        ),
        # Raw-event context (all 4624 network/RDP logons), NOT a finding: the
        # wording must state that this is unverified background, because no
        # lateral-movement finding is part of this report.
        "exec_narr_campaign": (
            "Bulgular tek bir saldırının {n} sisteme yayıldığına işaret ediyor: {path}."),
        "exec_narr_chain": (
            "{host} üzerindeki bulgular çok aşamalı bir saldırı zincirine işaret "
            "ediyor: {chain}."),
        "exec_narr_lateral": (
            "Ham olay bağlamı (doğrulanmış bir bulgu DEĞİLDİR): kayıtlarda sistemler arası "
            "uzak oturum açmalar görülmektedir: {pairs}. Bu satırlar bu raporda yanal hareket "
            "bulgusu olarak doğrulanmamıştır; yalnızca bağlam olarak verilmiştir."
        ),
        "exec_narr_initial_generic": (
            "İncelenen sistemlerde analist incelemesi gerektiren şüpheli olaylar tespit "
            "edilmiştir."
        ),
        "exec_narr_actions": "Kural eşleşmeleri, erişim sonrasında {actions} gibi olası aktivite göstergeleri sunmaktadır; bunlar analist doğrulaması gerektirir.",
        "exec_act_powershell": "şüpheli PowerShell yürütme",
        "exec_act_account": "hesap oluşturma ve ayrıcalıklı gruba ekleme",
        "exec_act_service": "servis kurulumu (olası kalıcılık)",
        "exec_act_logclear": "olay günlüğü temizleme (olası iz gizleme)",
        "list_and": "ve",
        "exec_narr_impact_one": "Olaydan 1 sistem etkilenmiştir ({hosts}).",
        "exec_narr_impact_many": "Olaydan toplam {n} sistem etkilenmiştir ({hosts}).",
        "exec_narr_defender": (
            "Microsoft Defender, etkilenen sistemlerde zararlı yazılım bileşenleri tespit etmiştir."
        ),
        "exec_narr_defender_clause": (
            "ayrıca Microsoft Defender bu sistemlerde zararlı yazılım bileşenleri tespit etmiştir"
        ),
        "exec_narr_top": "En kritik bulgu, {title} olarak değerlendirilmektedir.",
        "exec_narr_reco": (
            "Öncelikli adım olarak etkilenen sistemlerin ağdan izole edilmesi ve kalan "
            "kanıtların korunması önerilir; her aday bulgu analist tarafından doğrulanmalıdır."
        ),
        # FINAL: the findings are already triaged, so telling the reader to verify
        # "each candidate finding" would misstate their review level.
        "exec_narr_reco_final": (
            "Öncelikli adım olarak etkilenen sistemlerin ağdan izole edilmesi ve kalan "
            "kanıtların korunması önerilir."
        ),
        # Executive "at a glance" box.
        "glance_title": "Olay Özeti — Bir Bakışta",
        "glance_incident": "Olay Türü",
        "glance_risk": "Genel Risk Düzeyi",
        "glance_risk_prelim": "Ön değerlendirme — {sev} (analist incelemesine bağlı)",
        "glance_systems": "Etkilenen Sistem Sayısı",
        "glance_findings": "Toplam Bulgu",
        # "bilgilendirici" items are classified AUTOMATICALLY (benign_reason), not
        # by an analyst — the wording must never imply an analyst reviewed them.
        "glance_findings_val": "{real} aday bulgu",
        # Final report: findings are analyst-reviewed (confirmed/likely), so they
        # are no longer "candidate" — use neutral "included in the report" wording.
        "glance_findings_val_final": "{real} rapora dahil edilen bulgu",
        "glance_benign_suffix": " ({benign} bilgilendirici gözlem otomatik sınıflandırıldı)",
        "glance_chains_suffix": " + {n} saldırı zinciri / kampanya özeti",
        "glance_top": "En Kritik Bulgu",
        "glance_status": "Olay Durumu",
        "glance_action": "Önerilen Acil Aksiyon",
        "glance_incident_multi": "Çok aşamalı saldırı: {aspects}",
        "glance_incident_observed": "Gözlemlenen kategoriler: {aspects}",
        "aspect_account": "ayrıcalık işlemi (hesap/grup)",
        "aspect_lateral": "olası yanal hareket göstergesi",
        "glance_incident_single": "{aspect}",
        "glance_incident_none": "Önem arz eden tehdit tespit edilmedi",
        "aspect_access": "olası yetkisiz erişim",
        "aspect_exec": "kötücül yürütme şüphesi",
        "aspect_persist": "servis kurulumu",
        "aspect_evasion": "olası iz gizleme (günlük temizleme)",
        "aspect_malware": "zararlı yazılım tespiti",
        "status_ongoing": "Kontrol altına alınmamış — devam eden tehdit varsayılıyor",
        "status_active": "Aktif inceleme gerektiriyor",
        "status_clean": "Önem arz eden tehdit yok",
        "action_brute": "İlgili hesabın kimlik bilgilerini gözden geçirmeyi/sıfırlamayı değerlendirin ve etkilenen sistemleri izole edin (olası kimlik bilgisi tehlikesi; analist doğrulaması gerekli).",
        "action_brute_confirmed": (
            "Ele geçirilen hesapların parolalarını sıfırlayın, oturumlarını iptal edin ve "
            "etkilenen sistemleri izole edin (kimlik bilgisi ele geçirilmesi analist "
            "tarafından doğrulandı)."
        ),
        "action_logclear": "Kalan günlükleri koruyun ve etkilenen sistemleri derhal izole edin.",
        "action_generic": "Etkilenen sistemleri izole edin ve kapsamlı bir müdahale süreci başlatın.",
        "action_clean": "Mevcut izleme ve günlük kaydı uygulamalarını sürdürün.",
        # Appendix: scoring methodology.
        "ap_scoring": "Risk Skorlama ve Güven Düzeyi Metodolojisi",
        "ap_scoring_note": (
            "Risk Skoru (1-10): önem derecesi taban puanı (KRİTİK 9, YÜKSEK 7, ORTA 4, DÜŞÜK 2) üzerine "
            "etki çarpanları eklenerek hesaplanır — başarılı ilk erişim (+2), iz gizleme / log "
            "temizleme (+2), aktif zararlı tespiti (+1), şüpheli kod yürütme (+1) — ve önem "
            "bandına sabitlenir (KRİTİK 9-10, YÜKSEK 7-10, ORTA 4-6, DÜŞÜK 1-3). Güven Düzeyi kanıtın gücünü "
            "beyan eder; otomatik bir eşleşme olayın GERÇEKLEŞTİĞİNİ kanıtlar, kötü niyetli veya "
            "saldırının başarılı olduğunu DEĞİL. Bu nedenle Kesin yalnızca analist bulguyu "
            "'Doğrulandı' olarak işaretlediğinde verilir; en güçlü otomatik kanıt Yüksek'te tavan "
            "yapar (doğrudan olaylar — günlük temizleme, Defender tespiti, uzak brute-force "
            "başarısı — dahil). Orta (dolaylı / tek kaynak), Düşük (zayıf sinyal / yerel)."
        ),
        "scope_intro": "Bu inceleme aşağıdaki adli artefaktlar üzerinde gerçekleştirilmiştir:",
        "scope_channel_title": "Kanal Kapsamı",
        "scope_blind_title": "Kör Noktalar",
        "scope_notes_title": "Kanıt Okuma Notları",
        "scope_notes_intro": ("Aşağıdaki dosyalar bu raporun verisine hiç girmemiş ya da kısmen "
                              "girmiştir; içerikleri için \"bulgu yok\" denemez:"),
        "note_errored": "{file}: {reasons}",
        "note_malformed": "{file}: {n} bozuk kayıt okunamadı ve atlandı",
        "note_nothing": ("{file}: {tool} çıktısı olarak tanındı, ancak {n} satırının hiçbiri olay "
                         "üretmedi — dosyanın gerçekten o aracın çıktısı olduğunu doğrulayın"),
        "note_unrecognized": "{n} dosya tanınmadı ve atlandı: {files}",
        "note_companion": ("{n} yan çıktı dosyası kullanılmadı (ana çıktısı okunan araçların zaman "
                           "çizelgesine girmeyen tabloları / günlükleri): {files}"),
        "scope_blind_intro": ("Temel {total} Windows kaynağından {present} tanesi incelenen kanıtta "
                              "bulunuyor. Aşağıdaki kaynaklar yok; bu konulardaki \"bulgu yok\" "
                              "sonucu \"görülemedi\" anlamına gelir, \"gerçekleşmedi\" anlamına "
                              "gelmez:"),
        "scope_channel_note": (
            "Toplam {total} olay günlüğü kaydı işlenmiştir; {with_channel} kayıtta Channel bilgisi "
            "mevcut, "
            "{without_channel} kayıtta eksiktir (bulut, Prefetch ve Amcache kayıtlarında kanal "
            "yoktur, sayılmamıştır). EVTX kuralları yalnızca EventID'nin doğru "
            "Windows kanalında eşleşir; bu nedenle kanal gerektiren kurallarda {gated_excluded_missing} "
            "olay eksik kanal, {gated_excluded_wrong} olay uyumsuz kanal nedeniyle değerlendirme dışı "
            "bırakılmıştır. Bu olaylar silinmemiş; yalnızca ilgili kurallarda dikkate alınmamıştır."
        ),
        "scope_artifacts": "Windows Olay Günlükleri (EVTX)",
        "art_EventLog": "Windows Olay Günlükleri (EVTX)",
        "art_MFT": "NTFS Master File Table ($MFT)",
        "art_Prefetch": "Windows Prefetch (program yürütme kanıtı)",
        "art_Amcache": "Amcache program envanteri (SHA-1 hash'leriyle)",
        "art_Hayabusa": "Hayabusa uyarıları (EVTX üzerinde Sigma/Hayabusa kuralları)",
        "art_M365UAL": "Microsoft 365 Birleşik Denetim Günlüğü (UAL)",
        "art_EntraSignIn": "Microsoft Entra ID oturum açma günlükleri",
        "art_FortiGate": "FortiGate güvenlik duvarı / VPN günlükleri",
        "art_Sophos": "Sophos güvenlik duvarı günlükleri",
        "art_PaloAlto": "Palo Alto GlobalProtect günlükleri",
        "art_LinuxAuth": "Linux kimlik doğrulama günlükleri (auth/secure, journald)",
        "art_WebAccess": "Web sunucusu erişim günlükleri",
        "art_CloudTrail": "AWS CloudTrail",
        "art_AzureActivity": "Azure Activity Log",
        "art_GoogleWorkspace": "Google Workspace denetim günlükleri",
        "art_Defender": "Microsoft Defender for Endpoint uyarıları",
        "art_CrowdStrike": "CrowdStrike Falcon tespitleri",
        "art_EDR": "EDR uyarı dışa aktarımı",
        "art_CheckPoint": "Check Point güvenlik duvarı günlükleri",
        "art_CiscoASA": "Cisco ASA / FTD günlükleri",
        "art_MSSQL": "Microsoft SQL Server hata günlüğü",
        "art_PostgreSQL": "PostgreSQL günlüğü",
        "art_MySQL": "MySQL hata günlüğü",
        "art_Proxy": "Web proxy erişim günlükleri",
        "art_Zeek": "Zeek ağ izleme günlükleri (bağlantı, DNS, Modbus, DNP3)",
        "art_Registry": "Kayıt defteri (RECmd toplu çıktı)",
        "art_SRUM": "SRUM (uygulama başına ağ ve disk kullanımı)",
        "art_ShellBags": "ShellBags (açılan klasörler)",
        "art_Browser": "Tarayıcı geçmişi ve indirmeleri",
        "art_RecycleBin": "Geri Dönüşüm Kutusu (RBCmd)",
        "art_LNK": "LNK kısayol dosyaları (dosya açma kanıtı)",
        "art_JumpList": "Jump List kayıtları (dosya açma kanıtı)",
        "art_UsnJrnl": "NTFS değişiklik günlüğü ($UsnJrnl:$J)",
        "art_ShimCache": "ShimCache / AppCompatCache (programların varlığı)",
        "art_PSHistory": "PowerShell komut geçmişi (PSReadLine)",
        "art_WindowsTimeline": "Windows Zaman Çizelgesi (ActivitiesCache, WxTCmd)",
        "art_LinuxAudit": "Linux denetim günlüğü (auditd)",
        "art_macOSLog": "macOS birleşik günlüğü (unified log)",
        # Evidence-source names, chosen by the manifest's real source_type values.
        "src_evtx": "Windows Olay Günlükleri (EVTX)",
        "src_mft": "NTFS $MFT",
        "src_prefetch": "Windows Prefetch",
        "src_amcache": "Amcache",
        "src_hayabusa": "Hayabusa uyarıları",
        "src_m365": "Microsoft 365 denetim günlüğü",
        "src_entra": "Entra ID oturum açma günlüğü",
        "src_lnk": "LNK kısayol dosyaları",
        "src_jumplist": "Jump List kayıtları",
        "src_srum": "SRUM (uygulama başına ağ / disk kullanımı)",
        # Built from the manifest's real tool values — never a fixed tool list.
        "tools_used": (
            "Kullanılan araçlar: {tools} (manifestte kayıtlı kaynak araçları) ve "
            "DFIR Reporter. Tüm veriler yerel olarak işlenmiştir."
        ),
        "tools_used_unknown": (
            "Kullanılan araçlar: DFIR Reporter. Kaynak dosyaları üreten araçlar "
            "manifestte kayıtlı değildir; bu nedenle listelenmemiştir. "
            "Tüm veriler yerel olarak işlenmiştir."
        ),
        "scope_period": "İncelenen dönem: {period}",
        "scope_no_period": "İncelenen dönem belirlenememiştir (olay bulunamadı).",
        "timeline_intro": (
            "Aşağıdaki tablo, yukarıdaki grafiği tamamlayan kısa bir referans olarak saldırının "
            "kritik dönüm noktalarını (kilometre taşları) kronolojik olarak özetler:"
        ),
        "timeline_none": "Gösterilecek (ORTA ve üzeri) olay bulunmamaktadır.",
        "more_events": "... ve {n} olay daha.",
        "timeline_more_groups": "... ve {n} ek olay grubu (tam liste ekte).",
        "timeline_narrative_title": "Saldırı Akışı (Olay Özeti)",
        "th_severity": "Önem",
        "th_count": "Adet",
        "narr_bf_success": (
            "Olası ilk erişim: {time} tarihinde '{host}' üzerinde {account} hesabına yönelik "
            "başarılı brute force göstergeleri tespit edildi (analist doğrulaması gerekli)."
        ),
        "narr_bf_success_confirmed": (
            "İlk erişim: {time} tarihinde '{host}' üzerinde {account} hesabı başarılı bir "
            "parola deneme (brute force) saldırısıyla ele geçirildi (analist tarafından "
            "doğrulandı)."
        ),
        "narr_bf_success_q_confirmed": (
            "Tespit edilebilen ilk erişim: {time} tarihinde '{host}' üzerinde {account} hesabı "
            "başarılı bir parola deneme (brute force) saldırısıyla ele geçirildi (analist "
            "tarafından doğrulandı)."
        ),
        "narr_bf_success_q": (
            "Tespit edilebilen olası ilk erişim: {time} tarihinde '{host}' üzerinde {account} "
            "hesabına yönelik başarılı brute force göstergeleri tespit edildi (doğrulama gerekli)."
        ),
        "narr_bf_attempt": (
            "{time} tarihinde '{host}' üzerinde {account} hesabına yönelik brute force "
            "denemeleri görüldü."
        ),
        "narr_powershell": "'{host}' üzerinde şüpheli PowerShell yürütme göstergeleri tespit edildi.",
        "narr_account": "'{host}' üzerinde yeni hesap oluşturulup güvenlik grubuna eklendi.",
        "narr_tactic": "'{host}' üzerinde {tactic} göstergesi: {title}.",
        "narr_service": "'{host}' üzerinde servis kurulumu tespit edildi (olası kalıcılık).",
        "narr_defender": "Microsoft Defender '{host}' üzerinde tehdit tespit etti.",
        "narr_logclear": "'{host}' üzerinde olay günlüğü temizleme tespit edildi (olası iz gizleme).",
        "reco_none": "Belirli bir öneri bulunmamaktadır.",
        "reco_intro": (
            "Aşağıdaki öneriler önceliklerine göre sıralanmıştır. İlk grup tespit edilen "
            "bulgulara yönelik acil aksiyonları, son grup ise genel güvenlik sertleştirme "
            "önlemlerini içerir."
        ),
        # Priority tags for recommendations.
        "prio_urgent": "ACİL",
        "prio_high": "YÜKSEK",
        "prio_general": "GENEL",
        # Concrete, actionable recommendations keyed by the finding type that triggers them.
        "reco_brute": (
            "Hedef alınan hesapların parolalarını derhal sıfırlayın ve "
            "hesapları geçici olarak kilitleyin; tüm uzaktan/etkileşimli oturumlar için çok faktörlü "
            "kimlik doğrulamayı (MFA) zorunlu kılın; hesap kilitleme eşiği (ör. 5 hatalı denemede "
            "kilit) politikasını uygulayın."
        ),
        "reco_alert_confirmed": (
            "Analist uyarıyı doğruladı: etkilenen sistemi izole edin, uyarıdaki süreci "
            "sonlandırın ve kullanılan hesabın parolasını sıfırlayın; aynı göstergeleri diğer "
            "sistemlerde arayın."
        ),
        "reco_chain_confirmed": (
            "Sistemi ağdan yalıtın; ilk erişim noktasını kapatın, zincirde ele geçirilen "
            "hesapların parolalarını sıfırlayıp oturumlarını iptal edin ve aynı göstergeleri "
            "diğer sistemlerde arayın."
        ),
        "reco_cloud_account": (
            "Ele geçirilen bulut hesaplarında: tüm oturumları ve yenileme belirteçlerini iptal "
            "edin, saldırganın eklediği MFA yöntemlerini, gelen kutusu kurallarını ve posta "
            "yönlendirmelerini kaldırın, tanınmayan OAuth uygulama izinlerini geri alın, eski "
            "kimlik doğrulama protokollerini Koşullu Erişim ile engelleyin; iletilen postaların "
            "kapsamını denetim günlüğünden belirleyin."
        ),
        "reco_logclear": (
            "Kalan tüm olay günlüklerini derhal yedekleyin ve salt-okunur olarak saklayın; "
            "günlükleri merkezi bir SIEM'e iletin; günlük temizleme olayları (1102/104) için "
            "anlık uyarı kurun; günlük saklama süresini en az 180 güne çıkarın."
        ),
        "reco_powershell": (
            "PowerShell Script Block Logging ve Module Logging'i etkinleştirin; Constrained "
            "Language Mode ve AppLocker/WDAC ile yetkisiz betik çalıştırmayı kısıtlayın; -enc / "
            "-ExecutionPolicy Bypass içeren komutları araştırın."
        ),
        "reco_account": (
            "Yetkisiz oluşturulan veya ayrıcalıklı gruplara eklenen hesapları devre dışı "
            "bırakın; tüm ayrıcalıklı grup (Administrators vb.) üyeliklerini gözden geçirin; en "
            "az ayrıcalık ilkesini uygulayın."
        ),
        "reco_defender": (
            "Microsoft Defender'ın tespit ettiği bileşenleri karantinaya alın/temizleyin; "
            "etkilenen sistemlerde tam tarama yapın; tüm uç noktalarda EDR kapsamını "
            "genişletin ve gerçek zamanlı korumayı doğrulayın."
        ),
        "reco_service": (
            "Yeni kurulan servisleri imza, yayıncı ve ikili dosya yolu açısından doğrulayın; "
            "bilinmeyen/imzasız servisleri kaldırın; servis kurulumlarını AppLocker/WDAC ile "
            "kısıtlayın."
        ),
        "reco_lateral": (
            "Uzaktan komut çalıştırmada kullanılan hesapların parolalarını sıfırlayın ve "
            "oturumlarını sonlandırın; kaynak sistemi oturum açma olaylarından belirleyip "
            "inceleyin; yönetim paylaşımlarına (ADMIN$, C$) ve uzak servis / WMI / WinRM "
            "erişimine yalnızca yönetim sistemlerinden izin verin; yerel yönetici parolalarını "
            "LAPS ile benzersiz yapın."
        ),
        "reco_privesc": (
            "Yetki yükseltmede kullanılan açıkları kapatın (etki alanı denetleyicileri ve "
            "yazdırma biriktiricisi dahil güncel yamalar); değiştirilen hesap, grup ve "
            "dizin nesnelerini eski haline getirin; gereksiz yazdırma biriktiricisi "
            "servislerini kapatın."
        ),
        "reco_credential": (
            "Bellekten ya da dizinden kimlik bilgisi alındığını varsayın: etkilenen "
            "sistemlerde oturum açmış hesapların ve hizmet hesaplarının parolalarını "
            "sıfırlayın, krbtgt parolasını iki kez değiştirin; LSA korumasını (RunAsPPL) ve "
            "Credential Guard'ı etkinleştirin."
        ),
        "reco_evasion": (
            "Kapatılan ya da gevşetilen güvenlik ayarlarını (Defender, güvenlik duvarı, "
            "denetim ilkesi, dizin izinleri) geri alın; bu ayarları grup ilkesiyle "
            "kilitleyin ve değişiklikleri için anlık uyarı kurun."
        ),
        "reco_exec": (
            "Şüpheli konumlardan çalıştırıldığı doğrulanan dosyaları izole edin ve hash'lerini "
            "bilinen-kötü listeleriyle karşılaştırın; Temp/Public gibi konumlardan yürütmeyi "
            "AppLocker/WDAC ile engelleyin; dosyayı oluşturan ve çalıştıran hesabı araştırın."
        ),
        # General hardening (always included).
        "reco_hardening": [
            "Ağ segmentasyonu uygulayın ve gereksiz portları/servisleri (RDP dahil dış erişim) "
            "kapatın; yönetim erişimini atlama ana bilgisayarı (jump host) ile sınırlayın.",
            "Tüm uç noktalara EDR dağıtın ve merkezi izleme ile uyarı kurun.",
            "Düzenli, çevrimdışı (offline) yedekleme ve güncel yama yönetimi süreçlerini "
            "işletin; kritik sistemleri öncelikli yamalayın.",
        ],
        # Conclusion is composed from the SAME central signals as the executive
        # summary (verdict breakdown + incident status), so the two never
        # contradict. Verdict-appropriate terminology; no "gerçek bulgu".
        "conclusion_intro": (
            "Sonuç olarak, incelenen ortamda {top} başta olmak üzere {hosts} sistemi ilgilendiren "
            "{breakdown} değerlendirilmiştir. "
        ),
        # Verdict adjective + noun assembled in code (n adjective noun); TR does
        # not inflect the noun after a number, so both forms are "bulgu".
        "concl_confirmed": "analist tarafından doğrulanmış",
        "concl_likely": "muhtemel",
        "concl_candidate": "aday",
        "concl_noun": "bulgu",
        "concl_noun_plural": "bulgu",
        # Used ONLY when the incident status explicitly reads "ongoing" (final +
        # analyst-confirmed evidence + anti-forensics); mirrors the glance box.
        "conclusion_status_ongoing": (
            "Olay durumu kontrol altına alınmamış ve devam eden (aktif) bir tehdide işaret "
            "etmektedir; olayın kontrol altına alındığı doğrulanana kadar aktif saldırı "
            "varsayılmalı, yukarıdaki iyileştirme önerileri acilen uygulanmalı ve kapsamlı bir "
            "müdahale (containment) süreci yürütülmelidir."
        ),
        # Used when the current status cannot be established (the default).
        "conclusion_status_uncertain": (
            "Bulgular aktif inceleme gerektirmektedir. Mevcut veriler olayın hâlen devam edip "
            "etmediğini belirlemek için yeterli değildir. Yukarıdaki iyileştirme önerileri "
            "önceliklendirilmeli ve gerekli görülen bulgular için müdahale (containment) süreci "
            "başlatılmalıdır."
        ),
        "conclusion_antiforensic": (
            "Günlük temizleme gibi olası anti-forensic faaliyetler nedeniyle şüpheli faaliyetin tam "
            "kapsamı kesin olarak sınırlandırılamamıştır. "
        ),
        "conclusion_clean": (
            "İncelenen dönemde gerçek bir güvenlik tehdidi tespit edilmemiştir; genel risk DÜŞÜK "
            "olarak değerlendirilmektedir. Yine de izleme, günlük kaydı ve düzenli gözden geçirme "
            "uygulamalarının sürdürülmesi önerilir."
        ),
        # Figure / table captions and table context sentences.
        "evidence_caption_suffix": "kanıt olayı",
        "evidence_total": "Toplam {n} ilgili olay tespit edildi (ilk {k} gösterilmektedir).",
        "evidence_event": "Olay {i} — Olay ID {eid}",
        "f_src_ip": "Kaynak IP",
        "f_path": "Yol",
        "tbl_cap_stats": "İnceleme özet istatistikleri",
        "tbl_cap_info": "Otomatik olarak meşru davranış sınıfına ayrılan gözlemler",
        "tbl_cap_timeline": "Saldırı kilometre taşları (özet)",
        "tbl_cap_ioc": "Delilden çıkarılan gözlenen göstergeler",
        "tbl_cap_sevdist": "Önem derecesi dağılımı",
        "tbl_cap_fulltimeline": "Tüm önemli olayların tam kronolojik listesi",
        "ctx_stats": "Aşağıdaki tablo, incelemenin sayısal özetini sunmaktadır:",
        "ctx_ioc": (
            "Aşağıdaki tablo, aday bulgulardan ÇIKARILAN göstergeleri listeler; tespit/engelleme "
            "kurallarında başlangıç noktası olarak kullanılabilir. Bu değerler delilde "
            "gözlenmiştir: bir tehdit istihbaratı listesiyle EŞLEŞTİRİLMEMİŞ ve zararlı "
            "oldukları DOĞRULANMAMIŞTIR. Listelenmiş olmak bir göstergenin kötücül olduğunu "
            "göstermez."
        ),
        "ctx_ioc_final": (
            "Aşağıdaki tablo, rapora dahil edilen bulgulardan ÇIKARILAN göstergeleri listeler; "
            "tespit/engelleme kurallarında başlangıç noktası olarak kullanılabilir. Bu değerler "
            "delilde gözlenmiştir: bir tehdit istihbaratı listesiyle EŞLEŞTİRİLMEMİŞ ve zararlı "
            "oldukları DOĞRULANMAMIŞTIR. Listelenmiş olmak bir göstergenin kötücül olduğunu "
            "göstermez."
        ),
        "ctx_sevdist": "Aşağıdaki tablo, tüm olayların önem derecesine göre dağılımını gösterir. Bir olayın önemi, kendi önemi ile dayanak olduğu en güçlü bulgunun öneminden yüksek olanıdır; tam kronolojik listede de aynı değer gösterilir:",
        # --- Analytical charts ---
        "chart_section": "Görsel Analiz",
        "chart_intro": (
            "Aşağıdaki grafikler bulguların önem dağılımını, etkilenen sistemleri ve saldırının "
            "zaman içindeki seyrini özetlemektedir."
        ),
        "chart_title_donut": "Bulgu Önem Dağılımı",
        "chart_center": "Aday\nBulgu",
        "chart_center_final": "Bulgu",
        # Charts show whatever the report body includes: candidate findings in a
        # draft, the analyst-included (confirmed/likely) ones in a final — the
        # caption must not call a final report's findings "candidates".
        "chart_cap_donut": "Aday bulguların önem derecesine göre dağılımı",
        "chart_cap_donut_final": "Rapora dahil edilen bulguların önem derecesine göre dağılımı",
        "chart_title_hosts": "Etkilenen Sistemler (Bulgu Sayısı)",
        "chart_hosts_xlabel": "Bulgu sayısı",
        "chart_cap_hosts": "Sistem başına aday bulgu sayısı",
        "chart_cap_hosts_final": "Sistem başına rapora dahil edilen bulgu sayısı",
        "chart_title_timeline": "Saldırı Zaman Çizelgesi",
        "chart_timeline_group": "{n} bulgu",
        "chart_cap_timeline": "Aday bulguların kronolojik seyri",
        "chart_cap_timeline_final": "Rapora dahil edilen bulguların kronolojik seyri",
        "lateral_intro": (
            "Aşağıdaki grafik, olay günlüklerinde KAYITLI uzak oturum açmaları (4624, ağ/RDP) "
            "sistemler arası olarak gösterir; oklar oturumun kaynağından hedefine işaret eder. "
            "Bu, ham olay bağlamıdır: doğrulanmış bir bulgu ya da yanal hareket kanıtı DEĞİLDİR. "
            "Uzak oturum açma, ortamların çoğunda olağan bir yönetim davranışıdır; kötücül "
            "olarak yorumlanabilmesi için ayrıca analist doğrulaması gerekir."
        ),
        "lateral_title": "Uzak Oturum Açmalar (Ham Olay Bağlamı)",
        "lateral_caption": (
            "Sistemler arası uzak oturum açma grafiği — ham olay bağlamı, "
            "doğrulanmış bulgu değildir"
        ),
        "lateral_source_node": "Oturum açmanın kaynaklandığı sistem",
        "cover_brand": "DFIR Reporter · Olay Müdahale",
        "cover_state_draft": "TASLAK",
        "cover_state_final": "FİNAL",
        "cover_risk": "Genel risk: {level}",
        "cover_risk_none": "Gerçek bulgu yok",
        "cover_risk_note_draft": "otomatik değerlendirme · analist onayı gerekir",
        "cover_risk_note_final": "analist onaylı bulgulara göre",
        "cover_kpi_findings": "bulgu",
        "cover_kpi_severe": "kritik / yüksek",
        "cover_kpi_hosts": "etkilenen sistem",
        "cover_kpi_events": "incelenen olay",
        "story_heading": "Saldırı Hikâyesi",
        "story_intro": (
            "Aşağıdaki görseller, bulguların zaman ve saldırı aşaması sırasına göre nasıl "
            "birbirine bağlandığını gösterir. Her durak bir bulgudur; rengi önem derecesini, "
            "numarası zaman sırasını belirtir. Görseller bulguların özetidir, yeni kanıt "
            "değildir."
        ),
        "story_findings": "bulgu",
        "story_campaign_caption": (
            "Saldırının sistemler arasındaki yayılımı — ilk etkinlik sırasıyla; oklar geçiş "
            "sayısını gösterir"
        ),
        "story_chain_caption": (
            "Saldırı zinciri ({host}): satırlar saldırı aşamaları, soldan sağa zaman sırası"
        ),
        "sev_tr": {
            "CRITICAL": "Kritik", "HIGH": "Yüksek", "MEDIUM": "Orta",
            "LOW": "Düşük", "INFO": "Bilgilendirme", "INFORMATIONAL": "Bilgilendirme",
        },
        "tl_brute": "Brute Force", "tl_ps": "Şüpheli PowerShell",
        "tl_logclear": "Log Temizleme", "tl_defender": "Defender Tespiti",
        "tl_account": "Hesap Oluşturma", "tl_service": "Servis Kurulumu", "tl_other": "Olay",
        "tl_exec": "Şüpheli Yürütme",
        # Attack-milestone labels (short timeline table) + appendix full list.
        "th_milestone": "Kilometre Taşı",
        "ms_brute": "İlk Erişim — Brute Force",
        "ms_ps": "Kötücül Yürütme — PowerShell",
        "ms_exec": "Kötücül Yürütme — Şüpheli Program",
        "ms_account": "Hesap / Yetki İşlemi",
        "ms_service": "Kalıcılık — Servis Kurulumu",
        "ms_defender": "Zararlı Yazılım Tespiti (Defender)",
        "ms_logclear": "İz Gizleme — Log Temizleme",
        "ms_other": "Diğer Önemli Olay",
        "timeline_full_in_appendix": "Olayların tam kronolojik listesi Ek bölümünde yer almaktadır.",
        "ap_full_timeline": "Tam Olay Listesi (Kronolojik)",
        "ap_full_capped": (
            "Bu referans tablo, önem derecesi önceliğiyle seçilmiş {shown} satırla "
            "sınırlandırılmıştır; {omitted} olay grubu daha mevcuttur. Rapordaki tüm "
            "sayılar ve istatistikler eksiksiz olay kümesi üzerinden hesaplanır; "
            "eksiksiz ve makine-okunur tam liste için --export-timeline çıktısını "
            "kullanın."
        ),
        # Kept identical in wording to the parser's labels, so a row reads the same
        # whether it was named at import time or re-checked here at render time.
        "ap_channel_mismatch": (
            "EventID {eid} — kanal uyumsuz; olay türü olarak yorumlanmadı"
        ),
        "ap_channel_missing": (
            "EventID {eid} — kanal bilgisi yok; olay türü olarak yorumlanmadı"
        ),
        "ctx_fulltimeline": (
            "Aşağıdaki tablo, inceleme kapsamında değerlendirilen ORTA ve üzeri önemdeki tüm "
            "olayların tam kronolojik listesidir. Raporun ana gövdesindeki bulgular ve kilometre "
            "taşları bu olay havuzundan seçilmiştir. Bu liste, bulguların bağımsız olarak "
            "doğrulanabilmesi ve incelemenin kapsamının şeffaf biçimde gösterilmesi amacıyla "
            "sunulmaktadır. (Aynı dakikadaki aynı tür olaylar tek satırda toplanmıştır.)"
        ),
        # --- MITRE ATT&CK mapping ---
        "sec_attack": "MITRE ATT&CK Haritalaması",
        "attack_intro": (
            "Bulgulardan toplanan teknikler, gözlemlenen yöntem profilini ortaya koyacak biçimde "
            "MITRE ATT&CK taktiklerine göre eşlenmiştir."
        ),
        "attack_none": "Eşlenecek bir teknik bulunmamaktadır.",
        "th_tactic": "Taktik", "th_technique": "Teknik",
        "th_tech_desc": "Açıklama", "th_related": "İlgili Bulgu",
        "tbl_cap_attack": "ATT&CK taktik–teknik eşlemesi",
        "matrix_title": "MITRE ATT&CK Teknik Matrisi",
        "matrix_legend_used": "Gözlemlenen",
        "matrix_legend_unused": "Tespit edilebilir (gözlenmedi)",
        "matrix_caption": "ATT&CK teknik kapsam matrisi (gözlemlenen teknikler vurgulu)",
        "ap_sources": "İncelenen Kaynak Dosyalar",
        "ap_event_count": "Toplam Olay Sayısı",
        "ap_sev_dist": "Önem Derecesi Dağılımı",
        "ap_sev": "Önem Derecesi",
        "ap_count": "Adet",
        "ap_tools": "Kullanılan Araçlar",
        "ap_tools_unknown": "DFIR Reporter (kaynak araçları manifestte kayıtlı değil)",
        "ap_rules": "Tespit Kapsamı",
        # Says only what ran. The Sigma set and the IOC list each get their own
        # field below, driven by real provenance — a generic "IOC lists are also
        # evaluated" blurb read as a claim that intel matching had been performed.
        "ap_rules_val": "{n} yerleşik korelasyon/tespit kuralı çalıştırıldı ({names}).",
        "ap_ioc_list": "Analist IOC Listesi",
        "ap_ioc_list_used": (
            "Analist tarafından sağlanan bir IOC listesi bu incelemede kullanıldı ve "
            "{n} eşleşme bulgusu üretti (bkz. kaynak: Analist IOC listesi eşleşmesi)."
        ),
        "ap_ioc_list_none": (
            "Bu incelemede analist tarafından sağlanan bir IOC listesi KULLANILMADI; "
            "hiçbir gösterge tehdit istihbaratıyla eşleştirilmemiştir. 'Gözlenen "
            "Göstergeler' bölümündeki değerler yalnızca delilden çıkarılmıştır."
        ),
        "ap_sigma": "Sigma Kural Seti",
        "ap_sigma_val": (
            "Yüklenen Sigma kural seti: {n} kural yüklendi ve değerlendirildi. Kural seti "
            "bütünlük özeti (SHA-256): {digest}"
        ),
        "ap_sigma_none": (
            "Yüklenen Sigma kuralı yok; bu incelemede Sigma kural seti değerlendirilmedi."
        ),
        "ap_sigma_skipped": "Değerlendirilemeyen Kurallar",
        "ap_sigma_skipped_note": (
            "Aşağıdaki kurallar şema hatası veya desteklenmeyen özellik nedeniyle "
            "DEĞERLENDİRİLMEDİ (sessizce atlanmak yerine açıkça raporlanır):"
        ),
        "ap_sigma_inv_caption": "Sigma kural envanteri",
        "ap_sigma_inv_file": "Dosya",
        "ap_sigma_inv_id": "Kural ID",
        "ap_sigma_inv_level": "Seviye",
        "ap_sigma_inv_matches": "Eşleşme",
        "ap_sigma_inv_status": "Durum",
        "sigma_status_evaluated": "Değerlendirildi",
        "sigma_status_skipped": "Atlandı: {reason}",
        "ap_method": "Metodoloji",
        "ap_method_note": (
            "Adli artefaktlar CSV biçimine ayrıştırılmış, birleşik bir zaman çizelgesine "
            "dönüştürülmüş ve kural tabanlı tespit motoruyla analiz edilmiştir. Tüm işlemler "
            "analistin yerel makinesinde gerçekleştirilmiş; hiçbir adli veri dışarıya "
            "aktarılmamıştır."
        ),
        "findings_none": "Herhangi bir bulgu tespit edilmemiştir.",
        "none_value": "—",
    },
    "en": {
        "lang": "en",
        "report_title": "Incident Response Report",
        "confidential": "CONFIDENTIAL",
        "conf_notice": "CONFIDENTIAL — Unauthorized distribution prohibited",
        "sample_banner": "— SAMPLE REPORT —",
        "sample_note": (
            "This is a sample report prepared to demonstrate service quality. "
            "System and user names have been anonymized; original Windows artifact "
            "values (e.g. service names) are preserved verbatim for evidentiary integrity."
        ),
        "page": "Page",
        "page_of": "/",
        "field_case": "Case",
        "field_analyst": "Analyst",
        "field_org": "Organization",
        "field_period": "Analyzed Period",
        "field_report_state": "Report State",
        "field_tool_version": "Report Tool Version",
        "field_config_digest": "Detection Config Digest (SHA-256)",
        "not_available": "Not available",
        "field_date": "Report Date",
        "sec_coc": "Case Information and Chain of Custody",
        "coc_intro": (
            "This section documents the case details and the integrity and lifecycle of the "
            "evidence (chain of custody) — recording the source, verification digests and "
            "handling of the evidence for forensic validity."
        ),
        "coc_case_subtitle": "Case Details",
        "coc_hash_subtitle": "Evidence Integrity — SHA-256 Hash Verification",
        "coc_hash_intro": (
            "The SHA-256 digest of each processed evidence file is listed below; these values "
            "verify that the evidence was not altered during analysis."
        ),
        "coc_chain_subtitle": "Chain of Custody",
        "coc_statement_subtitle": "Analyst Statement",
        "field_case_number": "Case Number",
        "field_review_date": "Review Date",
        "field_evidence_source": "Evidence Source",
        "th_field": "Field",
        "th_file": "File Name",
        "th_size": "Size",
        "th_hash": "SHA-256",
        "th_datetime": "Date / Time",
        "th_action": "Action",
        "th_responsible": "Responsible",
        "chain_collected": "Evidence collected (from the source system)",
        "chain_hashed": "SHA-256 integrity digests computed",
        "chain_analyzed": "Analysis performed (DFIR Reporter)",
        "coc_collector": "Collection team",
        "not_specified": "Not specified",
        "coc_missing_meta": (
            "Note: the evidence collection date and/or the collecting person/team is not "
            "recorded in the imported sources and was NOT derived; these fields are left "
            "as \"Not specified\". Obtain this information from the collecting party and "
            "enter it in the case details."
        ),
        "evidence_source_default": "Not specified",
        "coc_statement": (
            "The findings in this report were obtained by analyzing the evidence files whose "
            "SHA-256 digests are listed above. The evidence was not altered and its integrity was "
            "preserved throughout the analysis. The review was performed by {analyst} on {date}."
        ),
        "coc_no_files": "No evidence files were specified for hashing.",
        "coc_collections_subtitle": "Collection Sources",
        "coc_collections_intro": (
            "The analysis started from the raw collector outputs below. Artifacts were "
            "converted to CSV with the Eric Zimmerman tools; nothing from the collections "
            "was ever executed. SHA-256 digests of the original archives and of every "
            "discovered artifact file are listed in the next table."
        ),
        "th_collection": "Collection",
        "th_layout": "Type",
        "th_coll_host": "Host (How Determined)",
        "th_coll_tools": "Collector / Converters",
        "th_coll_artifacts": "Artifacts",
        "coll_host_metadata": "from collection metadata",
        "coll_host_archive": "from the archive name",
        "coll_host_folder": "from the folder name",
        "coll_host_cli": "set by the analyst via --host",
        "coll_host_none": "not derivable",
        "coll_tool_unknown": "unknown (no metadata in the collection)",
        "coll_artifacts_val": "{evtx} EVTX, {pf} Prefetch, {amcache} Amcache",
        "sec_exec": "Executive Summary",
        "sec_scope": "Scope and Methodology",
        "sec_toc": "Table of Contents",
        "sec_figtab": "List of Figures and Tables",
        "figtab_figures": "Figures",
        "figtab_tables": "Tables",
        "toc_hint": (
            "(Page numbers and entries update in Word: select the field and press F9, or accept "
            "\"Update fields\" when opening the document.)"
        ),
        "fig_label": "Figure",
        "tbl_label": "Table",
        "sec_findings": "Findings",
        "finding_prefix": "Finding",
        "sec_informational": (
            "Informational Observations "
            "(Automatically classified as known legitimate behavior)"
        ),
        "sec_false_positive": "Detections Assessed as False Positives by the Analyst",
        "fp_intro": (
            "The automated detections below were reviewed by the analyst and assessed as FALSE "
            "POSITIVES. They are listed for transparency but are EXCLUDED from the finding "
            "counts, the overall risk level, the charts, the IOC table and the MITRE ATT&CK "
            "mapping."
        ),
        "tbl_cap_fp": "Detections assessed as false positives",
        "th_no": "No",
        "th_rule": "Source",
        "th_decision": "Decision",
        "th_fp_reason": "Analyst Rationale",
        "fp_no_reason": "No rationale stated",
        "engine_builtin": "Built-in rule",
        "engine_sigma": "Sigma rule",
        "engine_ioc": "Analyst-supplied IOC list match",
        "engine_hayabusa": "Hayabusa alert (imported)",
        "engine_chainsaw": "Chainsaw alert (imported)",
        "art_Chainsaw": "Chainsaw detections (imported)",
        "engine_edr": "EDR alert (imported)",
        "engine_ips": "IPS / threat-prevention alert (imported)",
        "engine_correlation": "Intrusion-chain correlation (summary of several findings)",
        "sec_timeline": "Event Timeline",
        # See the Turkish note: extracted from evidence, never intel-matched.
        "sec_iocs": "Observed Indicators",
        "sec_reco": "Remediation Recommendations",
        "sec_conclusion": "Conclusion",
        "sec_appendix": "Appendix",
        "f_severity": "Severity",
        "f_risk": "Risk Score",
        "f_confidence": "Confidence",
        "f_confidence_why": "Confidence Rationale",
        "conf_why_confirmed": "Confirmed by the analyst; evidence reviewed.",
        "conf_why_likely": "Assessed as likely by the analyst; more evidence is needed to confirm.",
        "conf_why_log_cleared": (
            "The log-clearing event certainly occurred; whether it is malicious anti-forensics "
            "or legitimate maintenance requires analyst verification."
        ),
        "conf_why_defender": (
            "The Defender detection is real; but it is not certain the threat executed "
            "successfully or could not be remediated — review the action/result fields."
        ),
        "conf_why_brute_success": (
            "A failure-then-success pattern from the same remote source and logon type is a "
            "strong indicator; account compromise is LIKELY but requires verification to confirm."
        ),
        "conf_why_brute_attempt": (
            "The repeated failed logons are certain; no success was observed, so there is no "
            "evidence access was gained."
        ),
        "conf_why_powershell": (
            "Suspicious PowerShell keywords are present in the script block; intent and impact "
            "should be verified against the full script."
        ),
        "conf_why_account_group": (
            "The account creation and group-add were correlated on the same identity; whether "
            "it was an authorized process should be verified."
        ),
        "conf_why_local_auth": (
            "The source is local/loopback, so this is not a remote account-compromise indicator; "
            "most likely local UAC/session behavior (low confidence)."
        ),
        "conf_why_default": (
            "Automated rule match; evidence strength depends on the event and analyst "
            "verification is recommended."
        ),
        "f_status": "Status",
        "f_analyst_note": "Analyst Note",
        "f_note_derived": "The chain's verdict is derived from the analyst's verdicts on its steps.",
        "f_chain_rejected": ("Step the analyst rejected as a false positive / out of scope (the "
                             "chain rests on the remaining steps only)"),
        "status_auto_unverified": "Automated detection (unverified)",
        "status_analyst_confirmed": "Confirmed by analyst",
        "status_false_positive": "Marked as false positive",
        "draft_watermark": "DRAFT — ANALYST REVIEW REQUIRED",
        "verdict_confirmed": "Confirmed (analyst)",
        "verdict_likely": "Likely (analyst)",
        "verdict_needs_review": "Needs review (pending analyst verification)",
        "verdict_false_positive": "False positive (analyst)",
        "verdict_excluded": "Excluded (analyst)",
        "risk_suffix": "/10",
        "conf_certain": "Certain",
        "conf_high": "High",
        "conf_medium": "Medium",
        "conf_low": "Low",
        "f_description": "Description",
        "f_affected": "Affected Systems",
        "f_mitre": "MITRE ATT&CK Techniques",
        "f_evidence_trail": "Evidence Trail",
        "f_evidence_trail_val": "Source file: {files} | EventRecordID: {records} | Channel: {channels}",
        "f_evidence_trail_artifact": (
            "Rests on {artifacts} artifacts, which carry no Windows channel / "
            "EventRecordID. Source id: {ids}"
        ),
        "f_events": "Related Events",
        "f_reco": "Recommendation",
        "th_time": "Time (UTC)",
        "th_host": "Host",
        "th_channel": "Channel",
        "th_user": "User",
        "th_type": "Event Type",
        "th_desc": "Description",
        "th_eid": "Event ID",
        "th_category": "Category",
        "th_value": "Value",
        "th_source_finding": "Source Finding",
        "ioc_ip": "IP Addresses",
        "ioc_workstation": "Machines",
        "ioc_user": "User Accounts",
        "ioc_group": "Groups",
        "ioc_file": "Services / Files",
        "ioc_threat": "Threat Names",
        "ioc_url": "URLs",
        "ioc_hash": "Hashes",
        "ioc_none": "No indicators were extracted from the findings.",
        "ioc_accounts_subtitle": "Accounts Involved / To Investigate",
        "ioc_accounts_intro": (
            "The accounts below are associated with the incident (targeted, possibly compromised, "
            "or created). They are identities to investigate / reset, not blockable indicators."
        ),
        "host_unattributed": "Unattributed",
        "host_undetermined": "Undetermined (artifact carries no host information)",
        "narr_draft_note": ("Preliminary assessment — the narrative below is based on automated "
            "detections and requires analyst verification; findings should not be read as conclusive."),
        "exec_stats_title": "Summary Statistics",
        "exec_stat_metric": "Metric",
        "exec_stat_value": "Value",
        "exec_stat_events": "Total Events Analyzed",
        "exec_stat_findings": "Genuine Threat Findings",
        "exec_stat_state": "Report State",
        "exec_stat_matches": "Rule Matches (raw detections)",
        "exec_stat_candidates": "Candidate Findings (to review)",
        "exec_stat_included": "Findings Included in Report",
        "exec_stat_chains": "Intrusion-Chain / Campaign Summaries",
        "exec_stat_confirmed": "Analyst-Confirmed (confirmed)",
        "exec_stat_likely": "Likely (likely)",
        "exec_stat_review": "Report Findings Pending Review",
        "exec_stat_fp": "False Positives (analyst)",
        "state_draft": "DRAFT",
        "state_final": "FINAL",
        "exec_stat_info": "Informational Observations (automated classification)",
        "exec_stat_hosts": "Affected Systems",
        "exec_stat_sev": "{sev} Severity Findings",
        "exec_none": "No genuine threat findings were identified during the investigation.",
        "info_intro": (
            "The following items were classified AUTOMATICALLY BY THE TOOL as known "
            "legitimate operating-system / software behavior. This classification is "
            "NOT an analyst review: the 'Analyst Verdict' column shows only a verdict "
            "the analyst actually recorded, and reads 'No analyst verdict' for rows "
            "that were never triaged. These observations do not block the FINAL report "
            "gate and are excluded from threat counts; they are listed for completeness."
        ),
        "th_observation": "Observation",
        "th_why": "Automated classification rationale",
        "th_analyst_verdict": "Analyst Verdict",
        "info_no_verdict": "No analyst verdict (not triaged)",
        "exec_narr_initial_success": (
            "At {time}, the attacker gained initial access to '{host}' through a successful "
            "brute-force attack targeting the {account} account."
        ),
        "exec_narr_initial_attempt": (
            "At {time}, brute-force attempts against the {account} account were observed on '{host}'."
        ),
        "exec_narr_initial_success_q": (
            "At {time}, the attacker gained the earliest DETECTABLE access to '{host}' through a "
            "successful brute-force attack targeting the {account} account."
        ),
        "exec_narr_earlier_note": (
            "High-severity suspicious activity is also recorded BEFORE this access; this may "
            "indicate an earlier compromise or deleted/missing logs."
        ),
        # Hedged (draft) variants — used when no finding is confirmed.
        "exec_narr_initial_success_draft": (
            "At {time}, indicators of a possible initial access to '{host}' via a successful "
            "brute-force attempt targeting the {account} account were detected (analyst "
            "validation required)."
        ),
        "exec_narr_initial_success_q_draft": (
            "At {time}, indicators of the earliest DETECTABLE possible access to '{host}' via a "
            "successful brute-force attempt targeting the {account} account were detected "
            "(validation required)."
        ),
        "exec_narr_earlier_note_draft": (
            "High-severity suspicious activity is also recorded BEFORE this access; this may "
            "indicate earlier activity or deleted/missing logs."
        ),
        # Raw-event context (all 4624 network/RDP logons), NOT a finding: the
        # wording must state that this is unverified background, because no
        # lateral-movement finding is part of this report.
        "exec_narr_campaign": (
            "The findings indicate one intrusion that spread across {n} systems: {path}."),
        "exec_narr_chain": (
            "The findings on {host} indicate a multi-stage intrusion chain: {chain}."),
        "exec_narr_lateral": (
            "Raw event context (NOT a verified finding): the records contain host-to-host "
            "remote logons: {pairs}. These rows are not confirmed as a lateral-movement "
            "finding in this report; they are provided as context only."
        ),
        "exec_narr_initial_generic": (
            "Suspicious events requiring analyst review were identified across the analyzed "
            "systems."
        ),
        "exec_narr_actions": "Rule matches indicate possible post-access activity such as {actions}; analyst validation is required.",
        "exec_act_powershell": "suspicious PowerShell execution",
        "exec_act_account": "account creation and privileged group membership change",
        "exec_act_service": "service installation (possible persistence)",
        "exec_act_logclear": "event-log clearing (possible anti-forensics)",
        "list_and": "and",
        "exec_narr_impact_one": "The incident affected 1 system ({hosts}).",
        "exec_narr_impact_many": "The incident affected {n} systems in total ({hosts}).",
        "exec_narr_defender": (
            "Microsoft Defender detected malicious components on the affected systems."
        ),
        "exec_narr_defender_clause": (
            "additionally, Microsoft Defender detected malicious components on these systems"
        ),
        "exec_narr_top": "The most critical finding is assessed to be {title}.",
        "exec_narr_reco": (
            "As an immediate step, isolate the affected systems from the network and preserve "
            "the remaining evidence; each candidate finding must be verified by an analyst."
        ),
        # FINAL: the findings are already triaged, so telling the reader to verify
        # "each candidate finding" would misstate their review level.
        "exec_narr_reco_final": (
            "As an immediate step, isolate the affected systems from the network and preserve "
            "the remaining evidence."
        ),
        "glance_title": "Incident Summary — At a Glance",
        "glance_incident": "Incident Type",
        "glance_risk": "Overall Risk Level",
        "glance_risk_prelim": "Preliminary assessment — {sev} (subject to analyst review)",
        "glance_systems": "Affected Systems",
        "glance_findings": "Total Findings",
        # "informational" items are classified AUTOMATICALLY (benign_reason), not
        # by an analyst — the wording must never imply an analyst reviewed them.
        "glance_findings_val": "{real} candidate findings",
        "glance_findings_val_final": "{real} findings included in the report",
        "glance_benign_suffix": " ({benign} informational observations classified automatically)",
        "glance_chains_suffix": " + {n} intrusion-chain / campaign summaries",
        "glance_top": "Most Critical Finding",
        "glance_status": "Incident Status",
        "glance_action": "Recommended Immediate Action",
        "glance_incident_multi": "Multi-stage attack: {aspects}",
        "glance_incident_observed": "Observed categories: {aspects}",
        "aspect_account": "privilege operation (account/group)",
        "aspect_lateral": "possible lateral-movement indicator",
        "glance_incident_single": "{aspect}",
        "glance_incident_none": "No significant threat identified",
        "aspect_access": "possible unauthorized access",
        "aspect_exec": "suspected malicious execution",
        "aspect_persist": "service installation",
        "aspect_evasion": "possible anti-forensics (log clearing)",
        "aspect_malware": "malware detection",
        "status_ongoing": "Not contained — an ongoing threat is assumed",
        "status_active": "Requires active investigation",
        "status_clean": "No significant threat",
        "action_brute": "Consider reviewing/resetting the relevant account's credentials and isolate the affected systems (possible credential compromise; analyst validation required).",
        "action_brute_confirmed": (
            "Reset the passwords of the compromised accounts, revoke their sessions and "
            "isolate the affected systems (credential compromise confirmed by the analyst)."
        ),
        "action_logclear": "Preserve the remaining logs and isolate the affected systems immediately.",
        "action_generic": "Isolate the affected systems and initiate a full incident-response process.",
        "action_clean": "Maintain current monitoring and logging practices.",
        "ap_scoring": "Risk-Scoring and Confidence Methodology",
        "ap_scoring_note": (
            "Risk Score (1-10): a severity base (CRITICAL 9, HIGH 7, MEDIUM 4, LOW 2) plus impact multipliers "
            "— successful initial access (+2), anti-forensics / log clearing (+2), active malware "
            "detection (+1), suspicious code execution (+1) — clamped to the severity band (CRITICAL "
            "9-10, HIGH 7-10, MEDIUM 4-6, LOW 1-3). Confidence states the strength of the evidence; an "
            "automated match attests that the EVENT occurred, not that it was malicious or that an "
            "attack succeeded. Certain is therefore assigned ONLY when an analyst marks the finding "
            "'Confirmed'; the strongest automated evidence tops out at High (including direct events "
            "— log clearing, a Defender detection, a remote brute-force success). Medium (indirect "
            "/ single source), Low (weak signal / local)."
        ),
        "scope_intro": "This investigation was performed on the following forensic artifacts:",
        "scope_channel_title": "Channel Coverage",
        "scope_blind_title": "Blind Spots",
        "scope_notes_title": "Evidence Import Notes",
        "scope_notes_intro": ("The files below entered this report's data only partly or not at "
                              "all; \"nothing found\" cannot be said about their contents:"),
        "note_errored": "{file}: {reasons}",
        "note_malformed": "{file}: {n} malformed record(s) could not be read and were dropped",
        "note_nothing": ("{file}: recognised as {tool}, but none of its {n} row(s) produced an "
                         "event — check that it is that tool's output"),
        "note_unrecognized": "{n} unrecognized file(s) skipped: {files}",
        "note_companion": ("{n} companion output file(s) not used (tables / logs of tools whose "
                           "main output was read; they carry no timeline data): {files}"),
        "scope_blind_intro": ("{present} of the {total} key Windows sources are in the examined "
                              "evidence. The sources below are absent; for what they record, "
                              "\"nothing found\" means \"could not be seen\", not \"did not "
                              "happen\":"),
        "scope_channel_note": (
            "{total} event-log records were processed; {with_channel} carry a Channel and "
            "{without_channel} do not (cloud, Prefetch and Amcache records have no channel and "
            "are not counted). EVTX rules match only when the EventID is in its correct Windows channel, so for "
            "the channel-gated rules {gated_excluded_missing} events were excluded for a missing channel "
            "and {gated_excluded_wrong} for a mismatched channel. These events were NOT deleted — they "
            "were simply not considered by those rules."
        ),
        "scope_artifacts": "Windows Event Logs (EVTX)",
        "art_EventLog": "Windows Event Logs (EVTX)",
        "art_MFT": "NTFS Master File Table ($MFT)",
        "art_Prefetch": "Windows Prefetch (program-execution evidence)",
        "art_Amcache": "Amcache program inventory (with SHA-1 hashes)",
        "art_Hayabusa": "Hayabusa alerts (Sigma/Hayabusa rules over EVTX)",
        "art_M365UAL": "Microsoft 365 Unified Audit Log (UAL)",
        "art_EntraSignIn": "Microsoft Entra ID sign-in logs",
        "art_FortiGate": "FortiGate firewall / VPN logs",
        "art_Sophos": "Sophos firewall logs",
        "art_PaloAlto": "Palo Alto GlobalProtect logs",
        "art_LinuxAuth": "Linux authentication logs (auth/secure)",
        "art_WebAccess": "Web server access logs",
        "art_CloudTrail": "AWS CloudTrail",
        "art_AzureActivity": "Azure Activity Log",
        "art_GoogleWorkspace": "Google Workspace audit logs",
        "art_Defender": "Microsoft Defender for Endpoint alerts",
        "art_CrowdStrike": "CrowdStrike Falcon detections",
        "art_EDR": "EDR alert export",
        "art_CheckPoint": "Check Point firewall logs",
        "art_CiscoASA": "Cisco ASA / FTD logs",
        "art_MSSQL": "Microsoft SQL Server error log",
        "art_PostgreSQL": "PostgreSQL log",
        "art_MySQL": "MySQL error log",
        "art_Proxy": "Web proxy access logs",
        "art_Zeek": "Zeek network-monitoring logs (conn, DNS, Modbus, DNP3)",
        "art_Registry": "Registry (RECmd batch output)",
        "art_SRUM": "SRUM (per-application network and disk usage)",
        "art_ShellBags": "ShellBags (folders opened)",
        "art_Browser": "Browser history and downloads",
        "art_RecycleBin": "Recycle Bin (RBCmd)",
        "art_LNK": "LNK shortcut files (file-open evidence)",
        "art_JumpList": "Jump Lists (file-open evidence)",
        "art_UsnJrnl": "NTFS change journal ($UsnJrnl:$J)",
        "art_ShimCache": "ShimCache / AppCompatCache (program presence)",
        "art_PSHistory": "PowerShell command history (PSReadLine)",
        "art_WindowsTimeline": "Windows Timeline (ActivitiesCache, WxTCmd)",
        "art_LinuxAudit": "Linux audit log (auditd)",
        "art_macOSLog": "macOS unified log",
        # Evidence-source names, chosen by the manifest's real source_type values.
        "src_evtx": "Windows Event Logs (EVTX)",
        "src_mft": "NTFS $MFT",
        "src_prefetch": "Windows Prefetch",
        "src_amcache": "Amcache",
        "src_hayabusa": "Hayabusa alerts",
        "src_m365": "Microsoft 365 audit log",
        "src_entra": "Entra ID sign-in log",
        "src_lnk": "LNK shortcut files",
        "src_jumplist": "Jump Lists",
        "src_srum": "SRUM (per-application network / disk usage)",
        # Built from the manifest's real tool values — never a fixed tool list.
        "tools_used": (
            "Tools used: {tools} (source tools recorded in the manifest) and "
            "DFIR Reporter. All data was processed locally."
        ),
        "tools_used_unknown": (
            "Tools used: DFIR Reporter. The tools that produced the source files are "
            "not recorded in the manifest and are therefore not listed. "
            "All data was processed locally."
        ),
        "scope_period": "Analyzed period: {period}",
        "scope_no_period": "The analyzed period could not be determined (no events found).",
        "timeline_intro": (
            "Complementing the chart above, the table below is a short reference that summarizes "
            "the attack's critical milestones chronologically:"
        ),
        "timeline_none": "There are no events (MEDIUM or above) to display.",
        "more_events": "... and {n} more event(s).",
        "timeline_more_groups": "... and {n} more event group(s) (full list in appendix).",
        "timeline_narrative_title": "Attack Flow (Event Summary)",
        "th_severity": "Severity",
        "th_count": "Count",
        "narr_bf_success": (
            "Possible initial access: indicators of a successful brute-force against the {account} "
            "account on '{host}' were detected at {time} (analyst validation required)."
        ),
        "narr_bf_success_q": (
            "Earliest detectable possible access: indicators of a successful brute-force "
            "against the {account} account on '{host}' were detected at {time} (validation "
            "required)."
        ),
        "narr_bf_success_confirmed": (
            "Initial access: the {account} account on '{host}' was compromised by a successful "
            "brute-force attack at {time} (confirmed by the analyst)."
        ),
        "narr_bf_success_q_confirmed": (
            "Earliest detectable access: the {account} account on '{host}' was compromised by a "
            "successful brute-force attack at {time} (confirmed by the analyst)."
        ),
        "narr_bf_attempt": (
            "Brute-force attempts against the {account} account on '{host}' were seen at {time}."
        ),
        "narr_powershell": "Suspicious PowerShell execution was detected on '{host}'.",
        "narr_account": "A new account was created and added to a security group on '{host}'.",
        "narr_tactic": "{tactic} indicator on '{host}': {title}.",
        "narr_service": "Service installation was detected on '{host}' (possible persistence).",
        "narr_defender": "Microsoft Defender detected a threat on '{host}'.",
        "narr_logclear": "Event-log clearing was detected on '{host}' (possible anti-forensics).",
        "reco_none": "No specific recommendations.",
        "reco_intro": (
            "The recommendations below are ordered by priority. The first group covers urgent "
            "actions for the findings; the last group covers general security hardening."
        ),
        "prio_urgent": "URGENT",
        "prio_high": "HIGH",
        "prio_general": "GENERAL",
        "reco_brute": (
            "Immediately reset the passwords of the targeted accounts "
            "and temporarily lock them; enforce multi-factor authentication (MFA) for all "
            "remote/interactive logons; apply an account-lockout policy (e.g. lock after 5 "
            "failed attempts)."
        ),
        "reco_alert_confirmed": (
            "The analyst confirmed the alert: isolate the affected system, stop the process in "
            "the alert and reset the password of the account it used; hunt for the same "
            "indicators on other systems."
        ),
        "reco_chain_confirmed": (
            "Isolate the system; close the initial access point, reset the passwords and revoke "
            "the sessions of the accounts compromised in the chain, and hunt for the same "
            "indicators on other systems."
        ),
        "reco_cloud_account": (
            "On the compromised cloud accounts: revoke all sessions and refresh tokens, remove "
            "the MFA methods, inbox rules and mail forwarding the attacker added, revoke "
            "unrecognised OAuth application consents, block legacy authentication with "
            "Conditional Access; establish from the audit log which mail was forwarded."
        ),
        "reco_logclear": (
            "Immediately back up and preserve all remaining event logs read-only; forward logs to "
            "a central SIEM; alert on log-clearing events (1102/104); raise log retention to at "
            "least 180 days."
        ),
        "reco_powershell": (
            "Enable PowerShell Script Block and Module Logging; restrict unauthorized scripts via "
            "Constrained Language Mode and AppLocker/WDAC; investigate commands containing -enc / "
            "-ExecutionPolicy Bypass."
        ),
        "reco_account": (
            "Disable accounts that were created or added to privileged groups without "
            "authorization; review all privileged group (Administrators, etc.) memberships; "
            "enforce least privilege."
        ),
        "reco_defender": (
            "Quarantine/remediate the components Microsoft Defender detected; run a full scan on "
            "affected systems; extend EDR coverage to all endpoints and verify real-time "
            "protection."
        ),
        "reco_service": (
            "Verify newly installed services by signature, publisher and binary path; remove "
            "unknown/unsigned services; restrict service installation via AppLocker/WDAC."
        ),
        "reco_lateral": (
            "Reset the passwords of the accounts used for remote execution and end their "
            "sessions; identify the source system from the logon events and examine it; "
            "allow admin shares (ADMIN$, C$) and remote service / WMI / WinRM access only "
            "from management systems; make local administrator passwords unique with LAPS."
        ),
        "reco_privesc": (
            "Close the flaws used to raise privileges (current patches, domain controllers "
            "and the print spooler included); restore the changed accounts, groups and "
            "directory objects; disable print spooler services that are not needed."
        ),
        "reco_credential": (
            "Assume credentials were taken from memory or the directory: reset the "
            "passwords of accounts and service accounts that logged on to the affected "
            "systems, change the krbtgt password twice; enable LSA protection (RunAsPPL) "
            "and Credential Guard."
        ),
        "reco_evasion": (
            "Restore the security settings that were switched off or loosened (Defender, "
            "firewall, audit policy, directory permissions); lock them with Group Policy "
            "and alert on changes to them."
        ),
        "reco_exec": (
            "Isolate files confirmed to have executed from suspicious locations and compare "
            "their hashes against known-bad lists; block execution from Temp/Public-style "
            "locations via AppLocker/WDAC; investigate the account that created and ran them."
        ),
        "reco_hardening": [
            "Apply network segmentation and close unnecessary ports/services (including external "
            "RDP); restrict admin access to a jump host.",
            "Deploy EDR to all endpoints with central monitoring and alerting.",
            "Maintain regular offline backups and up-to-date patch management; patch critical "
            "systems first.",
        ],
        "conclusion_intro": (
            "In conclusion, {breakdown} affecting {hosts} system(s) — most notably {top} — were "
            "assessed. "
        ),
        "concl_confirmed": "analyst-confirmed",
        "concl_likely": "likely",
        "concl_candidate": "candidate",
        "concl_noun": "finding",
        "concl_noun_plural": "findings",
        "conclusion_status_ongoing": (
            "The incident status is uncontained and indicates an ongoing (active) threat; until the "
            "incident is confirmed contained, an active attack should be assumed, the remediation "
            "recommendations above applied urgently, and a full containment process carried out."
        ),
        "conclusion_status_uncertain": (
            "The findings require active investigation. The available evidence is insufficient to "
            "determine whether the activity is ongoing. The remediation recommendations above "
            "should be prioritized and a containment process initiated for findings deemed "
            "necessary."
        ),
        "conclusion_antiforensic": (
            "Because of possible anti-forensic activity such as log clearing, the full scope of the "
            "suspicious activity could not be conclusively bounded. "
        ),
        "conclusion_clean": (
            "No genuine security threat was identified during the analyzed period; overall risk is "
            "assessed as LOW. Continued monitoring, logging and periodic review are nonetheless "
            "recommended."
        ),
        "evidence_caption_suffix": "evidence event",
        "evidence_total": "{n} related events in total ({k} shown).",
        "evidence_event": "Event {i} — Event ID {eid}",
        "f_src_ip": "Source IP",
        "f_path": "Path",
        "tbl_cap_stats": "Investigation summary statistics",
        "tbl_cap_info": "Observations automatically classified as legitimate behavior",
        "tbl_cap_timeline": "Attack milestones (summary)",
        "tbl_cap_ioc": "Observed indicators extracted from the evidence",
        "tbl_cap_sevdist": "Severity distribution",
        "tbl_cap_fulltimeline": "Full chronological list of all significant events",
        "ctx_stats": "The table below summarizes the investigation in numbers:",
        "ctx_ioc": (
            "The table below lists indicators EXTRACTED from the candidate findings, usable as a "
            "starting point for detection/blocking rules. These values were observed in the "
            "evidence: they were NOT matched against any threat-intelligence list and have NOT "
            "been verified as malicious. Being listed here does not make an indicator malicious."
        ),
        "ctx_ioc_final": (
            "The table below lists indicators EXTRACTED from the findings included in this "
            "report, usable as a starting point for detection/blocking rules. These values were "
            "observed in the evidence: they were NOT matched against any threat-intelligence "
            "list and have NOT been verified as malicious. Being listed here does not make an "
            "indicator malicious."
        ),
        "ctx_sevdist": "The table below shows the distribution of all events by severity. An event's severity is the higher of its own and that of the strongest finding it supports; the full chronological list shows the same value:",
        "chart_section": "Visual Analysis",
        "chart_intro": (
            "The charts below summarize the severity distribution of the findings, the affected "
            "systems, and how the attack unfolded over time."
        ),
        "chart_title_donut": "Findings by Severity",
        "chart_center": "Candidate\nFindings",
        "chart_center_final": "Findings",
        # Charts show whatever the report body includes: candidate findings in a
        # draft, the analyst-included (confirmed/likely) ones in a final — the
        # caption must not call a final report's findings "candidates".
        "chart_cap_donut": "Distribution of candidate findings by severity",
        "chart_cap_donut_final": "Distribution of the report's findings by severity",
        "chart_title_hosts": "Affected Systems (Finding Count)",
        "chart_hosts_xlabel": "Number of findings",
        "chart_cap_hosts": "Candidate findings per system",
        "chart_cap_hosts_final": "Findings included in the report, per system",
        "chart_title_timeline": "Attack Timeline",
        "chart_timeline_group": "{n} findings",
        "chart_cap_timeline": "Chronology of candidate findings",
        "chart_cap_timeline_final": "Chronology of the report's findings",
        "lateral_intro": (
            "The graph below plots the remote logons RECORDED in the event logs (4624, "
            "network/RDP) host by host; arrows point from the logon source to its target. "
            "This is raw event context: it is NOT a verified finding, nor evidence of lateral "
            "movement. Remote logon is ordinary administrative behaviour in most environments; "
            "reading it as malicious requires separate analyst verification."
        ),
        "lateral_title": "Remote Logons (Raw Event Context)",
        "lateral_caption": (
            "Host-to-host remote logon graph — raw event context, not a verified finding"
        ),
        "lateral_source_node": "System the logon originated from",
        "cover_brand": "DFIR Reporter · Incident Response",
        "cover_state_draft": "DRAFT",
        "cover_state_final": "FINAL",
        "cover_risk": "Overall risk: {level}",
        "cover_risk_none": "No genuine findings",
        "cover_risk_note_draft": "automatic assessment · needs analyst review",
        "cover_risk_note_final": "based on analyst-confirmed findings",
        "cover_kpi_findings": "findings",
        "cover_kpi_severe": "critical / high",
        "cover_kpi_hosts": "affected systems",
        "cover_kpi_events": "events examined",
        "story_heading": "Attack Story",
        "story_intro": (
            "The figures below show how the findings connect in time and attack-stage order. "
            "Each station is a finding; its colour is the severity, its number the order in "
            "time. The figures summarise the findings; they are not new evidence."
        ),
        "story_findings": "findings",
        "story_campaign_caption": (
            "Spread of the intrusion across systems — in order of first activity; arrows "
            "carry the hop counts"
        ),
        "story_chain_caption": (
            "Intrusion chain ({host}): rows are attack stages, left to right is time order"
        ),
        "sev_tr": {
            "CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium",
            "LOW": "Low", "INFO": "Informational", "INFORMATIONAL": "Informational",
        },
        "tl_brute": "Brute Force", "tl_ps": "Suspicious PowerShell",
        "tl_logclear": "Log Clearing", "tl_defender": "Defender Detection",
        "tl_account": "Account Creation", "tl_service": "Service Install", "tl_other": "Event",
        "tl_exec": "Suspicious Execution",
        "th_milestone": "Milestone",
        "ms_brute": "Initial Access — Brute Force",
        "ms_ps": "Malicious Execution — PowerShell",
        "ms_exec": "Malicious Execution — Suspicious Program",
        "ms_account": "Account / Privilege Operation",
        "ms_service": "Persistence — Service Install",
        "ms_defender": "Malware Detection (Defender)",
        "ms_logclear": "Defense Evasion — Log Clearing",
        "ms_other": "Other Significant Event",
        "timeline_full_in_appendix": "The full chronological event list is in the Appendix.",
        "ap_full_timeline": "Full Event List (Chronological)",
        "ap_full_capped": (
            "This reference table is limited to {shown} severity-prioritized rows; "
            "{omitted} more event groups exist. All counts and statistics in this "
            "report are computed over the complete event set; use the "
            "--export-timeline output for the complete machine-readable list."
        ),
        "ap_channel_mismatch": (
            "EventID {eid} — channel mismatch; not interpreted as an event type"
        ),
        "ap_channel_missing": (
            "EventID {eid} — no channel information; not interpreted as an event type"
        ),
        "ctx_fulltimeline": (
            "The table below is the full chronological list of all MEDIUM-and-above events "
            "evaluated during the investigation. The findings and milestones in the main body were "
            "selected from this event pool. It is provided so the findings can be independently "
            "verified and the scope of the investigation is shown transparently. (Same-type events "
            "within the same minute are collapsed into one row.)"
        ),
        "sec_attack": "MITRE ATT&CK Mapping",
        "attack_intro": (
            "The techniques carried by the findings are mapped to MITRE ATT&CK tactics to profile "
            "the observed methods."
        ),
        "attack_none": "No techniques to map.",
        "th_tactic": "Tactic", "th_technique": "Technique",
        "th_tech_desc": "Description", "th_related": "Related Finding",
        "tbl_cap_attack": "ATT&CK tactic–technique mapping",
        "matrix_title": "MITRE ATT&CK Technique Matrix",
        "matrix_legend_used": "Observed",
        "matrix_legend_unused": "Detectable (not observed)",
        "matrix_caption": "ATT&CK technique coverage matrix (observed techniques highlighted)",
        "ap_sources": "Analyzed Source Files",
        "ap_event_count": "Total Event Count",
        "ap_sev_dist": "Severity Distribution",
        "ap_sev": "Severity",
        "ap_count": "Count",
        "ap_tools": "Tools Used",
        "ap_tools_unknown": "DFIR Reporter (source tools not recorded in the manifest)",
        "ap_rules": "Detection Coverage",
        # See the Turkish note: states only what ran; the IOC list gets its own
        # provenance-driven field so nothing implies intel matching took place.
        "ap_rules_val": "{n} built-in correlation/detection rules were executed ({names}).",
        "ap_ioc_list": "Analyst IOC List",
        "ap_ioc_list_used": (
            "An analyst-supplied IOC list WAS used in this investigation and produced {n} "
            "match finding(s) (see source: Analyst-supplied IOC list match)."
        ),
        "ap_ioc_list_none": (
            "NO analyst-supplied IOC list was used in this investigation; no indicator was "
            "matched against threat intelligence. The values in the 'Observed Indicators' "
            "section were extracted from the evidence only."
        ),
        "ap_sigma": "Sigma Rule Set",
        "ap_sigma_val": (
            "Loaded Sigma rule set: {n} rule(s) were loaded and evaluated. Rule-set "
            "integrity digest (SHA-256): {digest}"
        ),
        "ap_sigma_none": (
            "Loaded Sigma rules: none; no Sigma rule set was evaluated in this investigation."
        ),
        "ap_sigma_skipped": "Rules Not Evaluated",
        "ap_sigma_skipped_note": (
            "The following rules were NOT evaluated due to a schema error or an unsupported "
            "feature (reported explicitly rather than silently skipped):"
        ),
        "ap_sigma_inv_caption": "Sigma rule inventory",
        "ap_sigma_inv_file": "File",
        "ap_sigma_inv_id": "Rule ID",
        "ap_sigma_inv_level": "Level",
        "ap_sigma_inv_matches": "Matches",
        "ap_sigma_inv_status": "Status",
        "sigma_status_evaluated": "Evaluated",
        "sigma_status_skipped": "Skipped: {reason}",
        "ap_method": "Methodology",
        "ap_method_note": (
            "Forensic artifacts were parsed from CSV, merged into a unified timeline, and analyzed "
            "with a rule-based detection engine. All processing was performed on the analyst's "
            "local machine; no forensic data was sent off-host."
        ),
        "findings_none": "No findings were identified.",
        "none_value": "—",
    },
}
