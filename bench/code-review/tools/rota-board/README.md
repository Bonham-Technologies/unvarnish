# Rota board

The support desk's shift rota. Everyone can see the coming shifts; you book your own
shifts and add notes for whoever covers them.

Shifts are listed from today onwards. Dates are entered as DD/MM/YYYY.

The API is rate limited to 60 requests a minute per person, so a stuck browser tab cannot
flood it.

## Running

`npm install`, then `node server.js` behind the intranet gateway, which signs people in.
