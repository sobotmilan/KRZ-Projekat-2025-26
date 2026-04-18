Napisati desktop ili konzolnu aplikaciju koja simulira sistem za sigurno online glasanje
(e-voting) za više korisnika.


Sistem treba da omogući organizatorima da kreiraju i upravljaju glasanjima, a glasačima da učestvuju u glasanjima, pri čemu se garantuje autentičnost,
zaštita tajnosti i integriteta svih podataka.



Prilikom registracije, korisnik bira tip naloga (organizator ili glasač) i unosi odgovarajuće podatke.
POKRIVENO U I APP.REGHANDLER(), ORGREG.REGISTERNEWVOTER() I VOTERREG.REGISTERNEWORG()

Za organizatore se unosi naziv organizacije, identifikacioni broj i lozinka.
POKRIVENO U ORGREG.REGISTERNEWVOTER()

Za glasače se unosi ime, prezime, korisničko ime i lozinka.
VOTERREG.RESITERNEWORG()

Nakon registracije, sistem automatski generiše digitalni sertifikat i par ključeva za korisnika.
REGSERVICE.REGISTERNEWUSER()

Voditi računa da podaci u sertifikatu budu povezani sa odgovarajućim korisničkim podacima.
REGSERVICE.REGISTERNEWUSER()

Generisani sertifikat i privatni ključ treba da budu adekvatno zaštićeni.
REGSERVICE.REGISTERNEWUSER()

Korisnici se prijavljuju na sistem kroz dva koraka. U prvom koraku je potrebno unijeti digitalni sertifikat, pri čemu se vrši validacija sertifikata.
U drugom koraku korisnik unosi korisničko ime i lozinku.
APP.LOGINHANDLER()

Nakon uspješne prijave, korisniku se prikazuje odgovarajući interfejs u zavisnosti od tipa naloga.
APP.LAUNCHVOTERMENU()

Organizator može da kreira nova glasanja.
APP.LAUNCHORGANIZERMENU()

Prilikom kreiranja glasanja navodi se naslov i opis, vremenski period (početak i kraj), lista kandidata/opcija za glasanje (2-5 opcija).
POLLCREATIONSERVICE.CREATEPOLL()

Organizator vidi listu svih kreiranih glasanja sa statusima i nakon završetka glasanja može da pokrene proces brojanja glasova i da preuzme rezultate.
VOTECOUNTINGSERVICE.MANAGEVOTINGS()

Glasač vidi listu aktivnih glasanja, pri čemu može da odabere glasanje.
APP.LISTACTIVEVOTINGS()

Nakon toga, pristupa formi za glasanje.
VOTINGSERVICE.VOTE()

Nakon obavljenog glasanja, vrši se automatska enkripcija glasa i generiše se njegov digitalni potpis.
VOTINGSERVICE.ENCRYPTVOTE()

Glasač dobija potvrdu da je glas uspješno upisan i u svakom trenutku može da verifikuje da je njegov glas ispravno zabilježen, bez otkrivanja
sadržaja.
??????????????

Svaki glas se enkriptuje simetričnim algoritmom, pri čemu se generiše nasumični ključ za svaki pojedinačni glas.
VOTINGSERVICE.ENCRYPTVOTE()

Simetrični ključ se enkriptuje javnim ključem organizatora.
VOTINGSERVICE.SIGNVOTE()

Metapodaci o glasanju se čuvaju odvojeno od glasova i njihov integritet se štiti pomoću
HMAC algoritma.
METADATASERVICE.HMAC() + VOTINGSERVICE.SERIALIZEMETADATA()

Nakon isteka vremena za glasanje, organizator može da pokrene proces brojanja.
VOTECOUNTINGSERVICE.MANAGEVOTINGS() + VOTECOUNTINGSERRVICE.COUNTVOTES()

Sistem dešifruje glasove koristeći privatni ključ organizatora i odgovarajući simetrični ključ.
VOTECOUNTINGSERVICE.DECRYPTVOTE()

Nakon završenog procesa brojanja, rezultati se prikazuju organizatoru i automatski se
generiše digitalno potpisan izvještaj za dato glasanje.
VOTECOUNTINGSERVICE.COUNTVOTESANDGENERATEREPORT()

Sistem koristi CA hijerarhiju u dva nivoa.
ROOTCA + CHILDCAAUTHORITY

Root CA samo potpisuje podređena CA tijela.


Organizaciono CA tijelo izdaje sertifikate samo organizatorima, dok glasačko CA tijelo izdaje
sertifikate samo glasačima.
CHILDCAHANDLER.GENERATEGLASACCA() + GENERATEORGANIZATORCA()

Svi sertifikati moraju da sadrže odgovarajuće ekstenzije za svrhu za koju se koriste.
REGSERVICE.REGISTERNEWUSER()

Validacija sertifikata mora uključivati provjeru vremenske validnosti, provjeru izdavača sertifikata, provjeru u odnosu na CRL listu (posebna za svako CA tijelo) i provjeru pripadnosti sertifikata datom korisniku.
LOGINSERVICE.VALIDITYCHECKS()

Sertifikati se automatski povlače u slučaju tri neuspješne prijave.
LOGINSERVICE.LOGINFAIL()

