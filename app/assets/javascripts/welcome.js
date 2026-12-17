$(function () {
  const mappingBtn = $(".start-mapping");
  if (!mappingBtn.prop("hash")) {
    mappingBtn.on("click", function (e) {
      e.preventDefault();
      mappingBtn.addClass("loading");

      if (navigator.geolocation) {
        navigator.geolocation.getCurrentPosition(geoSuccess, manualEdit);
      } else {
        manualEdit();
      }
    });
  }

  function geoSuccess(position) {
    location = OSM.path("/edit") + OSM.formatHash({
      zoom: 17,
      lat: position.coords.latitude,
      lon: position.coords.longitude
    });
  }

  function manualEdit() {
    location = OSM.path("/?edit_help=1");
  }
});
