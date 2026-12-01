import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:google_fonts/google_fonts.dart';
import 'package:supabase_flutter/supabase_flutter.dart';

/// Owner login (the account set as devices.owner_id). Not the device account.
class LoginScreen extends StatefulWidget {
  const LoginScreen({super.key});

  @override
  State<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends State<LoginScreen> with SingleTickerProviderStateMixin {
  final _formKey = GlobalKey<FormState>();
  final _email = TextEditingController();
  final _password = TextEditingController();
  final _emailFocus = FocusNode();
  final _passwordFocus = FocusNode();

  bool _busy = false;
  bool _obscure = true;
  String? _error;

  AnimationController? _enter;
  Animation<double>? _fade;
  Animation<Offset>? _slide;

  static const _ink = Color(0xFF1A3330);
  static const _muted = Color(0xFF4A6B66);
  static const _teal = Color(0xFF1F7A6E);
  static const _tealDeep = Color(0xFF145A52);
  static const _mist = Color(0xFFE7F2EF);
  static const _panel = Color(0xFFF7FBFA);

  void _setupAnimations({bool play = true}) {
    _enter?.dispose();
    final enter = AnimationController(vsync: this, duration: const Duration(milliseconds: 700));
    _enter = enter;
    _fade = CurvedAnimation(parent: enter, curve: Curves.easeOutCubic);
    _slide = Tween<Offset>(begin: const Offset(0, 0.06), end: Offset.zero)
        .animate(CurvedAnimation(parent: enter, curve: Curves.easeOutCubic));
    if (play) {
      enter.forward(from: 0);
    } else {
      enter.value = 1;
    }
  }

  @override
  void initState() {
    super.initState();
    _setupAnimations();
  }

  @override
  void reassemble() {
    super.reassemble();
    // Hot reload does not re-run initState; rebuild animations safely.
    _setupAnimations(play: false);
  }

  Future<void> _login() async {
    FocusScope.of(context).unfocus();
    if (!(_formKey.currentState?.validate() ?? false)) return;

    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await Supabase.instance.client.auth
          .signInWithPassword(email: _email.text.trim(), password: _password.text);
    } on AuthException catch (e) {
      setState(() => _error = e.message);
    } catch (e) {
      setState(() => _error = '$e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  void dispose() {
    _enter?.dispose();
    _email.dispose();
    _password.dispose();
    _emailFocus.dispose();
    _passwordFocus.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final bottomInset = MediaQuery.viewInsetsOf(context).bottom;

    return AnnotatedRegion<SystemUiOverlayStyle>(
      value: SystemUiOverlayStyle.dark.copyWith(statusBarColor: Colors.transparent),
      child: Scaffold(
        body: Stack(
          children: [
            const Positioned.fill(child: _MistBackground()),
            SafeArea(
              child: Center(
                child: ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 420),
                  child: FadeTransition(
                    opacity: _fade ?? const AlwaysStoppedAnimation(1),
                    child: SlideTransition(
                      position: _slide ?? const AlwaysStoppedAnimation(Offset.zero),
                      child: ListView(
                        padding: EdgeInsets.fromLTRB(24, 28, 24, 24 + bottomInset),
                        children: [
                          _brandHeader(),
                          const SizedBox(height: 28),
                          _loginPanel(),
                          const SizedBox(height: 20),
                          Text(
                            'Readings stay encrypted in the cloud. Keys stay on this phone.',
                            textAlign: TextAlign.center,
                            style: GoogleFonts.dmSans(
                              fontSize: 13,
                              height: 1.4,
                              color: _muted.withValues(alpha: 0.9),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _brandHeader() {
    return Column(
      children: [
        Container(
          width: 64,
          height: 64,
          decoration: BoxDecoration(
            shape: BoxShape.circle,
            color: Colors.white.withValues(alpha: 0.72),
            border: Border.all(color: _teal.withValues(alpha: 0.18)),
          ),
          child: const Icon(Icons.water_drop_outlined, size: 30, color: _tealDeep),
        ),
        const SizedBox(height: 18),
        Text(
          'HumMon',
          style: GoogleFonts.fraunces(
            fontSize: 40,
            fontWeight: FontWeight.w600,
            height: 1.05,
            letterSpacing: -0.8,
            color: _ink,
          ),
        ),
        const SizedBox(height: 8),
        Text(
          'Encrypted humidity monitor',
          textAlign: TextAlign.center,
          style: GoogleFonts.dmSans(
            fontSize: 15,
            height: 1.35,
            color: _muted,
          ),
        ),
      ],
    );
  }

  Widget _loginPanel() {
    final fieldBorder = OutlineInputBorder(
      borderRadius: BorderRadius.circular(14),
      borderSide: BorderSide(color: _teal.withValues(alpha: 0.18)),
    );

    return Material(
      color: _panel.withValues(alpha: 0.92),
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(22),
        side: BorderSide(color: Colors.white.withValues(alpha: 0.7)),
      ),
      child: Padding(
        padding: const EdgeInsets.fromLTRB(20, 22, 20, 20),
        child: Form(
          key: _formKey,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                'Owner sign in',
                style: GoogleFonts.fraunces(
                  fontSize: 22,
                  fontWeight: FontWeight.w600,
                  color: _ink,
                ),
              ),
              const SizedBox(height: 6),
              Text(
                'Use the owner account linked to your devices — not the device upload account.',
                style: GoogleFonts.dmSans(fontSize: 13.5, height: 1.4, color: _muted),
              ),
              const SizedBox(height: 20),
              TextFormField(
                controller: _email,
                focusNode: _emailFocus,
                keyboardType: TextInputType.emailAddress,
                textInputAction: TextInputAction.next,
                autocorrect: false,
                enableSuggestions: false,
                autofillHints: const [AutofillHints.email],
                onFieldSubmitted: (_) => _passwordFocus.requestFocus(),
                validator: (v) {
                  final value = (v ?? '').trim();
                  if (value.isEmpty) return 'Enter your e-mail';
                  if (!value.contains('@')) return 'Enter a valid e-mail';
                  return null;
                },
                style: GoogleFonts.dmSans(fontSize: 16, color: _ink),
                decoration: InputDecoration(
                  labelText: 'E-mail',
                  hintText: 'you@example.com',
                  prefixIcon: const Icon(Icons.mail_outline_rounded, color: _teal),
                  filled: true,
                  fillColor: Colors.white,
                  border: fieldBorder,
                  enabledBorder: fieldBorder,
                  focusedBorder: fieldBorder.copyWith(
                    borderSide: const BorderSide(color: _teal, width: 1.6),
                  ),
                  labelStyle: GoogleFonts.dmSans(color: _muted),
                ),
              ),
              const SizedBox(height: 14),
              TextFormField(
                controller: _password,
                focusNode: _passwordFocus,
                obscureText: _obscure,
                textInputAction: TextInputAction.done,
                autofillHints: const [AutofillHints.password],
                onFieldSubmitted: (_) => _busy ? null : _login(),
                validator: (v) {
                  if ((v ?? '').isEmpty) return 'Enter your password';
                  return null;
                },
                style: GoogleFonts.dmSans(fontSize: 16, color: _ink),
                decoration: InputDecoration(
                  labelText: 'Password',
                  prefixIcon: const Icon(Icons.lock_outline_rounded, color: _teal),
                  suffixIcon: IconButton(
                    tooltip: _obscure ? 'Show password' : 'Hide password',
                    onPressed: () => setState(() => _obscure = !_obscure),
                    icon: Icon(
                      _obscure ? Icons.visibility_outlined : Icons.visibility_off_outlined,
                      color: _muted,
                    ),
                  ),
                  filled: true,
                  fillColor: Colors.white,
                  border: fieldBorder,
                  enabledBorder: fieldBorder,
                  focusedBorder: fieldBorder.copyWith(
                    borderSide: const BorderSide(color: _teal, width: 1.6),
                  ),
                  labelStyle: GoogleFonts.dmSans(color: _muted),
                ),
              ),
              if (_error != null) ...[
                const SizedBox(height: 14),
                _errorBanner(_error!),
              ],
              const SizedBox(height: 20),
              SizedBox(
                height: 52,
                child: FilledButton(
                  onPressed: _busy ? null : _login,
                  style: FilledButton.styleFrom(
                    backgroundColor: _tealDeep,
                    foregroundColor: Colors.white,
                    disabledBackgroundColor: _tealDeep.withValues(alpha: 0.45),
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
                    textStyle: GoogleFonts.dmSans(fontSize: 16, fontWeight: FontWeight.w600),
                  ),
                  child: AnimatedSwitcher(
                    duration: const Duration(milliseconds: 220),
                    child: _busy
                        ? const SizedBox(
                            key: ValueKey('busy'),
                            width: 22,
                            height: 22,
                            child: CircularProgressIndicator(strokeWidth: 2.4, color: Colors.white),
                          )
                        : const Text('Sign in', key: ValueKey('idle')),
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _errorBanner(String message) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: const Color(0xFFFFF1F0),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: const Color(0xFFE8B4AE)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Icon(Icons.error_outline_rounded, size: 20, color: Color(0xFFB42318)),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              message,
              style: GoogleFonts.dmSans(
                fontSize: 13.5,
                height: 1.35,
                color: const Color(0xFF912018),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _MistBackground extends StatelessWidget {
  const _MistBackground();

  @override
  Widget build(BuildContext context) {
    return DecoratedBox(
      decoration: const BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            Color(0xFFD9EBE7),
            Color(0xFFE7F2EF),
            Color(0xFFC9DFD9),
          ],
          stops: [0.0, 0.45, 1.0],
        ),
      ),
      child: CustomPaint(painter: _RipplePainter()),
    );
  }
}

class _RipplePainter extends CustomPainter {
  @override
  void paint(Canvas canvas, Size size) {
    final paint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.2
      ..color = const Color(0xFF1F7A6E).withValues(alpha: 0.08);

    final centers = [
      Offset(size.width * 0.85, size.height * 0.12),
      Offset(size.width * -0.05, size.height * 0.72),
      Offset(size.width * 0.55, size.height * 1.02),
    ];

    for (final c in centers) {
      for (var i = 1; i <= 4; i++) {
        canvas.drawCircle(c, 48.0 * i, paint);
      }
    }

    final soft = Paint()
      ..style = PaintingStyle.fill
      ..color = Colors.white.withValues(alpha: 0.22);
    canvas.drawCircle(Offset(size.width * 0.2, size.height * 0.18), 70, soft);
    canvas.drawCircle(Offset(size.width * 0.9, size.height * 0.55), 90, soft);
  }

  @override
  bool shouldRepaint(covariant CustomPainter oldDelegate) => false;
}
