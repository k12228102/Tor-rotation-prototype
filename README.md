# Tor-rotation-prototype
here are some instructions on how to use this prototype. onion_connect_test.py is a tool to test connection, integration_test.py is for testing if everything is running correctly. If its the first time you use this prototype, please test first the code(steps 1 to 5)
HowTo use the code:

prerequisites: 

having python3 and tor installed,

having the next lines in the document torrc (the location is /etc/tor/torrc):

SocksPort 127.0.0.1:9050

ControlPort 127.0.0.1:9051

CookieAuthentication 1

CookieAuthFileGroupReadable 1

Allow the current user to access the Tor authentication cookie by allowing current user to this group with the command:

sudo usermod -aG debian-tor "$USER" (this is for debian and the command can change taking the OS in count).

steps to test the code:

1- create a virtual environment (python3 -m venv .venv)

2- Activate it: (source .venv/bin/activate)

3- Upgrade pip: (python3 -m pip install --upgrade pip)

4- Install the Python dependencies: (python3 -m pip install -r requirements.txt)

5- Run: python3 integration_test.py --tests 3 (in order to test the complete system)

IF you wish to run a web page using the rotator:

1a- start a local HTTP server: python3 -m http.server 8080 --bind 127.0.0.1

2a- in a second terminal do step 2 and run: python3 rotator.py \ --interval 120 \ --overlap 30 \ --prepublish 60 \ --await-publication

3a- in a third terminal do step 2 and run: python3 client_get_onion.py

4a- Copy the address shown as "Current" and open it in Tor Browser.

IF you wish to test the connection without using the tor browser manually:

1b- do step 2a, then step 3a, using the address shown as "Current" run : python3 onion_connect_test.py Address.onion --timeout 60 (change "Address.onion").
